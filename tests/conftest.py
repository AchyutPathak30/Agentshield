import sys
from pathlib import Path

# Ensure the parent of agentshield is on sys.path so 'import agentshield.*' works
root = Path(__file__).resolve().parent.parent
if str(root.parent) not in sys.path:
    sys.path.insert(0, str(root.parent))
if str(root) not in sys.path:
    sys.path.insert(0, str(root))
