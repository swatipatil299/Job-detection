"""Command-line use:  python3 cli.py message.txt   (or paste text as arguments)"""
import json
import sys

from detector import analyse

if __name__ == "__main__":
    if len(sys.argv) > 1:
        try:
            with open(sys.argv[1], encoding="utf-8") as f:
                text = f.read()
        except OSError:
            text = " ".join(sys.argv[1:])
    else:
        text = sys.stdin.read()
    print(json.dumps(analyse(text), indent=2))
