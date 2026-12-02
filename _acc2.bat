@echo off
cd /d C:\Users\KATHY\.cline\data\workspaces\chat\qaccs-mcp
type _acc.py | docker run -i --rm --network none --entrypoint python qaccs-mcp:1.3.0 - > _acc.out 2>&1
exit\n
