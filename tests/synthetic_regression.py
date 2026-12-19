#!/usr/bin/env python3
"""Synthetic CTF regression: run ls-cli against fixture pcaps and check expectations.
Usage: python3 tests/synthetic_regression.py [path-to-ls-cli]"""
import subprocess,json,os,sys,glob

ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI=sys.argv[1] if len(sys.argv)>1 else os.path.join(ROOT,'target/release/ls-cli')
manifest=json.load(open(os.path.join(ROOT,'tests/fixtures/manifest.json')))
passed,failed=0,[]
for fixture,meta in sorted(manifest.items()):
    pcap=os.path.join(ROOT,'tests/fixtures',fixture)
    if not os.path.exists(pcap):failed.append((fixture,'missing'));continue
    db='/tmp/synth_reg.db'
    try:
        r=subprocess.run([CLI,pcap,'--db',db],capture_output=True,timeout=300)
        if r.returncode!=0:failed.append((fixture,'cli error'));continue
        j=json.loads(r.stdout)
        mod=meta['expect_module'];exp=meta['expect']
        mods={m.get('module_id'):m for m in j['modules']}
        if mod not in mods:failed.append((fixture,f'module {mod} missing'));continue
        blob=json.dumps(mods[mod])
        if exp.isdigit() or len(exp)<20 and not exp.startswith('flag{'):
            ok=exp in blob
        else:
            ok=exp in blob
        # also accept global flag scan hit for flag-like expectations
        if not ok and exp.startswith('flag{'):
            flags_mod=mods.get('flags',{})
            ok=exp in json.dumps(flags_mod)
        if ok:passed+=1
        else:failed.append((fixture,f'{exp} not found in {mod}'))
    except subprocess.TimeoutExpired:failed.append((fixture,'timeout'))
    except Exception as e:failed.append((fixture,str(e)[:80]))
print(f'synthetic regression: {passed}/{len(manifest)} passed')
for f,why in failed:print('FAIL',f,why)
sys.exit(1 if failed else 0)
