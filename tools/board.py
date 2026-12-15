"""Configurable Kanban synchronization (GitHub Projects v2, issue/PR fallback, or disabled)."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess

from tools.workflow_config import validate_hostname

BOARD_MODES = ("disabled", "issue_pr_fallback", "github_projects")
CANONICAL_STATES = ("todo", "in_progress", "done")


def validate_board_config(config):
    """Validate board configuration without hardcoding any board or field IDs."""
    if not isinstance(config, dict) or config.get("version") != 1:
        raise ValueError("Board config must be a JSON object with version 1.")
    mode = config.get("mode")
    if mode not in BOARD_MODES:
        raise ValueError(f"Unsupported board mode: {mode!r}")
    if mode == "github_projects":
        proj = config.get("project")
        if not isinstance(proj, dict):
            raise ValueError("github_projects mode requires a 'project' configuration object.")
        if not isinstance(proj.get("owner"), str) or not proj["owner"].strip():
            raise ValueError("project.owner must be a non-empty string.")
        if type(proj.get("number")) is not int or proj["number"] < 1:
            raise ValueError("project.number must be a positive integer.")
        if not isinstance(proj.get("status_field"), str) or not proj["status_field"].strip():
            raise ValueError("project.status_field must be a non-empty string.")
        mapping = proj.get("status_mapping")
        if not isinstance(mapping, dict) or set(mapping.keys()) != set(CANONICAL_STATES):
            raise ValueError("project.status_mapping must define todo, in_progress, and done.")
        for key, val in mapping.items():
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"project.status_mapping.{key} must be a non-empty string.")
    return config


def load_board_config(path):
    """Load and validate a board configuration JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_board_config(data)


class InMemoryBoardAdapter:
    """Isolated fixture board adapter with optional permission/write fault injection."""

    def __init__(self, items=None, permission_denied=False, fail_on_update=False):
        self.items = {int(k): copy.deepcopy(v) for k, v in (items or {}).items()}
        self.permission_denied = permission_denied
        self.fail_on_update = fail_on_update
        self.mutation_log = []

    def get_item(self, issue_id):
        return copy.deepcopy(self.items.get(int(issue_id)))

    def set_status(self, issue_id, target_state, actor, mapped_label):
        if self.permission_denied:
            raise PermissionError("Missing GitHub Projects write permission.")
        if self.fail_on_update:
            raise RuntimeError("Injected board update failure.")
        iid = int(issue_id)
        item = self.items.setdefault(iid, {"status": "todo", "owner": None, "issue_state": "open", "open_prs": []})
        prev = item.get("status", "todo")
        item["status"] = target_state
        item["mapped_status"] = mapped_label
        item["owner"] = actor if target_state == "in_progress" else None
        self.mutation_log.append({
            "issue_id": iid,
            "from": prev,
            "to": target_state,
            "mapped_label": mapped_label,
            "actor": actor,
        })
        return copy.deepcopy(item)


class GitHubProjectsBoardAdapter:
    """GitHub Projects v2 GraphQL adapter using configured owner, number, and field mapping."""

    PROJECT_META_QUERY = """
    query($owner:String!, $number:Int!, $field:String!) {
      repositoryOwner(login:$owner) {
        ... on User {
          projectV2(number:$number) {
            id
            field(name:$field) {
              ... on ProjectV2SingleSelectField {
                id
                options { id name }
              }
            }
          }
        }
        ... on Organization {
          projectV2(number:$number) {
            id
            field(name:$field) {
              ... on ProjectV2SingleSelectField {
                id
                options { id name }
              }
            }
          }
        }
      }
    }
    """

    PROJECT_ITEMS_QUERY = """
    query($projectId:ID!, $field:String!, $cursor:String) {
      node(id:$projectId) {
        ... on ProjectV2 {
          items(first:100, after:$cursor) {
            pageInfo { hasNextPage endCursor }
            nodes {
              id
              fieldValueByName(name:$field) {
                ... on ProjectV2ItemFieldSingleSelectValue { name }
              }
              content {
                ... on Issue {
                  id
                  number
                  state
                  repository { nameWithOwner }
                  assignees(first:10) { nodes { login } }
                }
              }
            }
          }
        }
      }
    }
    """

    ISSUE_ID_QUERY = """
    query($owner:String!, $repo:String!, $number:Int!) {
      repository(owner:$owner, name:$repo) {
        issue(number:$number) { id }
      }
    }
    """

    ADD_ITEM_MUTATION = """
    mutation($projectId:ID!, $contentId:ID!) {
      addProjectV2ItemById(input:{projectId:$projectId, contentId:$contentId}) {
        item { id }
      }
    }
    """

    UPDATE_FIELD_MUTATION = """
    mutation($projectId:ID!, $itemId:ID!, $fieldId:ID!, $optionId:String!) {
      updateProjectV2ItemFieldValue(
        input:{projectId:$projectId, itemId:$itemId, fieldId:$fieldId, value:{singleSelectOptionId:$optionId}}
      ) {
        projectV2Item { id }
      }
    }
    """

    def __init__(self, project_config, repo=None, runner=None, host=None):
        self.cfg = project_config
        self.repo = repo
        self.runner = runner
        self.host = validate_hostname(host, "host") if host else None

    def _graphql(self, query, variables):
        if self.runner:
            payload = self.runner(query, variables)
            if isinstance(payload, dict) and payload.get("errors"):
                msg = "; ".join(str(e.get("message", e)) for e in payload["errors"])
                if "permission" in msg.lower() or "forbidden" in msg.lower() or "scope" in msg.lower():
                    raise PermissionError(msg)
                raise RuntimeError(msg)
            return payload.get("data", {}) if isinstance(payload, dict) else {}
        cmd = ["gh", "api", "graphql"]
        env = dict(os.environ)
        if self.host and self.host != "github.com":
            cmd.extend(["--hostname", self.host])
            env["GH_HOST"] = self.host
        cmd.extend(["-f", f"query={query}"])
        for k, v in variables.items():
            if v is None:
                continue
            cmd.extend(["-F" if isinstance(v, int) else "-f", f"{k}={v}"])
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=30, env=env)
        if proc.returncode != 0:
            err = proc.stderr.strip()
            if "permission" in err.lower() or "forbidden" in err.lower() or "403" in err or "scope" in err.lower():
                raise PermissionError(err)
            raise RuntimeError(err or f"gh exited with {proc.returncode}")
        payload = json.loads(proc.stdout)
        if payload.get("errors"):
            msg = "; ".join(str(e.get("message", e)) for e in payload["errors"])
            if "permission" in msg.lower() or "forbidden" in msg.lower() or "scope" in msg.lower():
                raise PermissionError(msg)
            raise RuntimeError(msg)
        return payload.get("data", {})

    def _resolve_project_meta(self):
        data = self._graphql(
            self.PROJECT_META_QUERY,
            {"owner": self.cfg["owner"], "number": self.cfg["number"], "field": self.cfg["status_field"]},
        )
        proj = (data.get("repositoryOwner") or {}).get("projectV2")
        if not proj or not proj.get("id"):
            raise RuntimeError(f"Project #{self.cfg['number']} not found for owner {self.cfg['owner']}.")
        field = proj.get("field") or {}
        if not field.get("id"):
            raise RuntimeError(f"Status field '{self.cfg['status_field']}' not found on project #{self.cfg['number']}.")
        options = {opt["name"]: opt["id"] for opt in field.get("options") or []}
        return proj["id"], field["id"], options

    def _find_project_item(self, project_id, issue_id):
        cursor = None
        for _ in range(50):
            data = self._graphql(
                self.PROJECT_ITEMS_QUERY,
                {"projectId": project_id, "field": self.cfg["status_field"], "cursor": cursor},
            )
            conn = (data.get("node") or {}).get("items") or {}
            for node in conn.get("nodes") or []:
                content = node.get("content") or {}
                if content.get("number") != int(issue_id):
                    continue
                if self.repo:
                    item_repo = (content.get("repository") or {}).get("nameWithOwner", "")
                    if item_repo and item_repo.lower() != self.repo.lower():
                        continue
                return node
            pinfo = conn.get("pageInfo") or {}
            if not pinfo.get("hasNextPage"):
                break
            cursor = pinfo.get("endCursor")
        return None

    def get_item(self, issue_id):
        project_id, _, _ = self._resolve_project_meta()
        node = self._find_project_item(project_id, issue_id)
        if not node:
            return None
        raw_status = (node.get("fieldValueByName") or {}).get("name")
        reverse_map = {v.lower(): k for k, v in self.cfg["status_mapping"].items()}
        canonical = reverse_map.get(raw_status.lower(), "todo") if isinstance(raw_status, str) else "todo"
        content = node.get("content") or {}
        assignees = [a["login"] for a in ((content.get("assignees") or {}).get("nodes") or [])]
        return {
            "item_id": node["id"],
            "status": canonical,
            "mapped_status": raw_status,
            "owner": assignees[0] if assignees else None,
            "issue_state": (content.get("state") or "OPEN").lower(),
        }

    def set_status(self, issue_id, target_state, actor, mapped_label):
        project_id, field_id, options = self._resolve_project_meta()
        option_id = options.get(mapped_label)
        if not option_id:
            raise RuntimeError(
                f"Status option '{mapped_label}' not found in field '{self.cfg['status_field']}'."
            )
        node = self._find_project_item(project_id, issue_id)
        if node:
            item_id = node["id"]
        else:
            if not self.repo or "/" not in self.repo:
                raise RuntimeError("Repository 'OWNER/REPO' is required to add an issue to Projects v2.")
            repo_owner, repo_name = self.repo.split("/", 1)
            issue_data = self._graphql(
                self.ISSUE_ID_QUERY,
                {"owner": repo_owner, "repo": repo_name, "number": int(issue_id)},
            )
            content_id = ((issue_data.get("repository") or {}).get("issue") or {}).get("id")
            if not content_id:
                raise RuntimeError(f"Issue #{issue_id} not found in {self.repo}.")
            added = self._graphql(self.ADD_ITEM_MUTATION, {"projectId": project_id, "contentId": content_id})
            item_id = ((added.get("addProjectV2ItemById") or {}).get("item") or {}).get("id")
            if not item_id:
                raise RuntimeError(f"Failed to add issue #{issue_id} to project.")
        self._graphql(
            self.UPDATE_FIELD_MUTATION,
            {"projectId": project_id, "itemId": item_id, "fieldId": field_id, "optionId": option_id},
        )
        return {
            "item_id": item_id,
            "status": target_state,
            "mapped_status": mapped_label,
            "owner": actor if target_state == "in_progress" else None,
        }


def _derive_fallback_state(item):
    if not item:
        return "todo"
    if item.get("issue_state") == "closed":
        return "done"
    if item.get("status") == "in_progress" or item.get("owner") or item.get("open_prs"):
        return "in_progress"
    return "todo"


def sync_board_status(
    config,
    issue_id,
    target_state,
    actor,
    adapter=None,
    merge_confirmed=False,
    issue_closed=False,
    apply=False,
    repo=None,
    host=None,
):
    """Synchronize an issue's Kanban status with dry-run, concurrent-claim, and error guards."""
    cfg = validate_board_config(config)
    if target_state not in CANONICAL_STATES:
        raise ValueError(f"Unsupported target_state: {target_state}")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a non-empty string.")

    mode = cfg["mode"]
    if mode == "disabled":
        return {
            "status": "DISABLED",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": False,
            "mutated": False,
            "reason": "Board synchronization is intentionally disabled.",
        }

    if adapter is None and mode == "github_projects" and apply:
        adapter = GitHubProjectsBoardAdapter(cfg["project"], repo=repo, host=host)

    try:
        current_item = adapter.get_item(issue_id) if adapter else None
    except PermissionError as exc:
        return {
            "status": "PERMISSION_DENIED",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": True,
            "mutated": False,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "status": "INCOMPLETE",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": True,
            "mutated": False,
            "error": str(exc),
        }

    current_state = (
        _derive_fallback_state(current_item)
        if mode == "issue_pr_fallback"
        else (current_item.get("status", "todo") if current_item else "todo")
    )
    current_owner = current_item.get("owner") if current_item else None

    if target_state == "in_progress" and current_state == "in_progress":
        if current_owner and current_owner != actor:
            return {
                "status": "CONCURRENT_CLAIM",
                "mode": mode,
                "issue_id": int(issue_id),
                "current_owner": current_owner,
                "incomplete": True,
                "mutated": False,
                "reason": f"Issue #{issue_id} is already claimed in_progress by {current_owner}.",
            }
        if current_owner == actor:
            return {
                "status": "UNCHANGED",
                "mode": mode,
                "issue_id": int(issue_id),
                "state": "in_progress",
                "incomplete": False,
                "mutated": False,
            }

    if target_state == "done" and not (merge_confirmed and issue_closed):
        return {
            "status": "BLOCKED",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": True,
            "mutated": False,
            "reason": "Transition to 'done' requires both merge_confirmed=True and issue_closed=True.",
        }

    if mode == "issue_pr_fallback":
        return {
            "status": "FALLBACK_SYNCED",
            "mode": mode,
            "issue_id": int(issue_id),
            "from": current_state,
            "to": target_state,
            "incomplete": False,
            "mutated": False,
        }

    mapped_label = cfg["project"]["status_mapping"][target_state]
    if not apply:
        return {
            "status": "PREVIEW",
            "mode": mode,
            "issue_id": int(issue_id),
            "from": current_state,
            "to": target_state,
            "mapped_label": mapped_label,
            "incomplete": False,
            "mutated": False,
        }

    try:
        adapter.set_status(issue_id, target_state, actor, mapped_label)
        return {
            "status": "SYNCED",
            "mode": mode,
            "issue_id": int(issue_id),
            "from": current_state,
            "to": target_state,
            "mapped_label": mapped_label,
            "incomplete": False,
            "mutated": True,
        }
    except PermissionError as exc:
        return {
            "status": "PERMISSION_DENIED",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": True,
            "mutated": False,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "status": "INCOMPLETE",
            "mode": mode,
            "issue_id": int(issue_id),
            "incomplete": True,
            "mutated": False,
            "error": str(exc),
        }


def reconcile_aborted_work(config, issue_id, actor, adapter=None, apply=False, repo=None, host=None):
    """Return aborted in-progress work back to todo only if owned by actor."""
    cfg = validate_board_config(config)
    mode = cfg["mode"]
    if mode == "disabled":
        return {"status": "DISABLED", "issue_id": int(issue_id), "incomplete": False, "mutated": False}

    if adapter is None and mode == "github_projects" and apply:
        adapter = GitHubProjectsBoardAdapter(cfg["project"], repo=repo, host=host)

    try:
        current_item = adapter.get_item(issue_id) if adapter else None
    except PermissionError as exc:
        return {"status": "PERMISSION_DENIED", "issue_id": int(issue_id), "incomplete": True, "mutated": False, "error": str(exc)}
    except Exception as exc:
        return {"status": "INCOMPLETE", "issue_id": int(issue_id), "incomplete": True, "mutated": False, "error": str(exc)}

    current_owner = current_item.get("owner") if current_item else None
    if current_owner and current_owner != actor:
        return {
            "status": "CONCURRENT_CLAIM",
            "issue_id": int(issue_id),
            "current_owner": current_owner,
            "incomplete": True,
            "mutated": False,
            "reason": f"Cannot reconcile abort: claim belongs to {current_owner}.",
        }
    return sync_board_status(
        cfg,
        issue_id=issue_id,
        target_state="todo",
        actor=actor,
        adapter=adapter,
        apply=apply,
        repo=repo,
        host=host,
    )
