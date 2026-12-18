import subprocess,os,sys,sqlite3,json,urllib.request,time,zipfile,io,shutil,tempfile,pathlib
sys.stdout.reconfigure(encoding="utf8")
root=pathlib.Path(__file__).resolve().parents[1]
tmp=os.environ.get("TEMP") or os.environ.get("TMPDIR") or tempfile.gettempdir()
exe=os.environ.get("LS_CLI")
if not exe:
    for cand in [root/"target/release/ls-cli.exe",root/"target/release/ls-cli",root/"target/debug/ls-cli.exe",root/"target/debug/ls-cli"]:
        if cand.exists(): exe=str(cand);break
if not exe: raise SystemExit("ls-cli not found; build first or set LS_CLI")
round_tag=sys.argv[1] if len(sys.argv)>1 else "ghx"
queries=sys.argv[2].split(",") if len(sys.argv)>2 else ["ctf+pcap+writeup"]
work=os.path.join(tmp,round_tag+"work")
os.makedirs(work,exist_ok=True)
seen=set();repos=[]
for q in queries:
    try:
        url="https://api.github.com/search/repositories?q="+urllib.parse.quote(q)+"&sort=stars&per_page=15"
        req=urllib.request.Request(url,headers={"User-Agent":"ctf-harvest","Accept":"application/vnd.github+json"})
        d=json.loads(urllib.request.urlopen(req,timeout=25).read())
        for it in d.get("items",[]):
            fn=it["full_name"]
            if fn not in seen:seen.add(fn);repos.append(fn)
    except Exception as e:print("q err",q,e,flush=True)
    time.sleep(2)
print("repos:",len(repos),flush=True)
def rm_rf(path):
    for _ in range(4):
        try:
            if os.path.isdir(path):shutil.rmtree(path)
            elif os.path.exists(path):os.remove(path)
            return True
        except Exception:time.sleep(1.2)
    return False
tested=0;ok=0;panics_total=0;flags_found=[]
for fn in repos[:100]:
    data=None
    for branch in ["master","main"]:
        try:
            req=urllib.request.Request("https://codeload.github.com/%s/zip/refs/heads/%s"%(fn,branch),headers={"User-Agent":"ctf-h"})
            data=urllib.request.urlopen(req,timeout=40).read()
            break
        except Exception:pass
    if not data or len(data)<1000:continue
    try:zf=zipfile.ZipFile(io.BytesIO(data))
    except Exception:continue
    pcaps=[n for n in zf.namelist() if n.lower().endswith((".pcap",".pcapng",".cap",".btsnoop",".snoop",".log"))]
    if not pcaps:continue
    print(fn,"pcaps:",len(pcaps),flush=True)
    for n in pcaps[:8]:
        try:raw=zf.read(n)
        except Exception:continue
        if len(raw)>80*1048576 or len(raw)<64:continue
        fp=os.path.join(work,"t.pcap");open(fp,"wb").write(raw)
        db=os.path.join(work,"t.db")
        for s in ["","-journal","-wal","-shm"]:rm_rf(db+s)
        tested+=1
        try:
            r=subprocess.run([exe,fp,"--db",db],capture_output=True,timeout=180)
            if r.returncode!=0:continue
            try:
                con=sqlite3.connect(db)
                npkts=con.execute("select count(*) from packets").fetchone()[0]
                panics=r.stderr.decode("utf8","replace").count("panicked");panics_total+=panics
                fl=[]
                try:
                    fr=con.execute("select result_json from module_results where module_id='flags'").fetchone()
                    if fr:
                        fd=json.loads(fr[0]);fl=[f.get("value","")[:70] for f in (fd.get("flags") or [])][:3]
                except Exception:pass
                con.close()
                if npkts>0 and panics==0:ok+=1
                if fl:flags_found.append((fn,os.path.basename(n),fl))
                print(" %s pkts=%d panics=%d flags=%s"%(os.path.basename(n)[:40],npkts,panics,fl),flush=True)
            except Exception:print(" %s DBERR"%os.path.basename(n)[:40],flush=True)
        except subprocess.TimeoutExpired:
            print(" %s TIMEOUT"%os.path.basename(n)[:40],flush=True)
        except Exception:pass
        for s in ["","-journal","-wal","-shm"]:rm_rf(db+s)
        rm_rf(os.path.join(work,"t.artifacts"))
print(round_tag.upper(),"DONE tested",tested,"ok",ok,"panics",panics_total,"flagfiles",len(flags_found),flush=True)
for fn,n,fl in flags_found[:30]:print("FLAGSRC",fn,n,fl,flush=True)
