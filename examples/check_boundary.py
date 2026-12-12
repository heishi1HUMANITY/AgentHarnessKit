"""Demonstration only. Production inputs must come from a resolved dependency graph."""
from collections import deque
import json
from pathlib import Path
import sys


def forbidden_path(graph, start, forbidden):
    queue = deque([[start]])
    visited = {start}
    while queue:
        path = queue.popleft()
        if path[-1] == forbidden:
            return path
        for dependency in graph[path[-1]]:
            if dependency not in visited:
                visited.add(dependency)
                queue.append(path + [dependency])
    return None


if __name__ == "__main__":
    graph = json.loads(Path("graph.json").read_text(encoding="utf-8"))
    try:
        path = forbidden_path(graph, "ui", "accounting")
    except KeyError as exc:
        sys.exit(f"Missing graph node: {exc}")
    if path:
        sys.exit("Unexpected dependency: " + " -> ".join(path))
