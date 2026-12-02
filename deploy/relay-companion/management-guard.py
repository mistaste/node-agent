#!/usr/bin/python3
import subprocess,sys
name='guardex_aux_relay_management'
tables=subprocess.check_output(['nft','list','tables']).decode().splitlines()
prefix=('delete table inet '+name+'\n') if 'table inet '+name in tables else ''
rules=''
if sys.argv[1]=='apply':
 rules='table inet '+name+' { chain input { type filter hook input priority -6; policy accept; ip saddr 80.241.216.139 tcp dport 8098 accept; tcp dport 8098 reject; }; };\n'
elif sys.argv[1]!='remove':
 raise SystemExit('invalid guard operation')
if prefix or rules:
 subprocess.run(['nft','-f','-'],input=(prefix+rules).encode(),check=True)
