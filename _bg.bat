@echo off
cd /d C:\Users\KATHY\.cline\data\workspaces\chat\qaccs-mcp
docker build -q -t qaccs-mcp:1.3.0 . > _bg.out 2> _bg.err
exit\n
