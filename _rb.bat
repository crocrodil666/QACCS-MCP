@echo off
cd /d C:\Users\KATHY\.cline\data\workspaces\chat\qaccs-mcp
docker build -q -t qaccs-mcp:1.3.1 . > _rb.out 2> _rb.err
exit\n
