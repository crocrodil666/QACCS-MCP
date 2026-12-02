@echo off
cd /d C:\Users\KATHY\.cline\data\workspaces\chat\qaccs-mcp
python _rp.py > _rp.out 2>&1
python -m pytest tests\test_signature_hygiene.py -q --tb=line > _sh3.out 2>&1
exit
