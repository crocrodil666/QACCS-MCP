@echo off
cd /d %~dp0
type _acc3.py | docker run -i --rm --entrypoint python qaccs-mcp:1.3.0 - > _acc3.out 2>&1
exit\n
