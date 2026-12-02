#!/usr/bin/env python3
"""Lightweight incremental IPv4 HTTP abuse monitor. Dry-run by default."""
import argparse, bisect, collections, csv, datetime, fcntl, ipaddress, json, os, queue, re, socket, subprocess, threading, time
from pathlib import Path

LOG = re.compile(rb'^(\S+) \S+ \S+ \[([^]]+)\] "([^" ]+) ([^" ]+)[^" ]*" (\d{3})')
# Standard combined log has HTTP version after path; accept it separately.
LOG = re.compile(rb'^(\S+) \S+ \S+ \[([^]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3})(?: |$)')
STATIC = re.compile(rb'\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|webp|avif|map)(?:\?|$)', re.I)
FEEDS = {
 'Google Common':'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
 'Google Special':'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
 'Google Fetchers':'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
 'Google Fetchers Google':'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
 'Bingbot':'https://www.bing.com/toolbox/bingbot.json',
 'OpenAI Search':'https://openai.com/searchbot.json', 'OpenAI GPTBot':'https://openai.com/gptbot.json',
 'OpenAI ChatGPT User':'https://openai.com/chatgpt-user.json','OpenAI Ads':'https://openai.com/adsbot.json'}

def emit(**v):
    print(json.dumps(v,ensure_ascii=False),flush=True)

def networks(path):
    out=[]
    for line in Path(path).read_text().splitlines():
        s=line.split('#',1)[0].split()
        if s:
            try: out.append(ipaddress.ip_network(s[0],strict=False))
            except ValueError: pass
    return out

def ec_ranges():
    base=Path('/var/lib/csf/Geo')
    with (base/'GeoLite2-Country-Locations-en.csv').open() as f:
        ids={r['geoname_id'] for r in csv.DictReader(f) if r['country_iso_code']=='EC'}
    if not ids: raise ValueError('No EC entries')
    ranges=[]
    with (base/'GeoLite2-Country-Blocks-IPv4.csv').open() as f:
        for r in csv.DictReader(f):
            if (r['geoname_id'] or r['registered_country_geoname_id']) in ids:
                n=ipaddress.ip_network(r['network']); ranges.append((int(n.network_address),int(n.broadcast_address)))
    if not ranges: raise ValueError('No EC networks')
    ranges.sort(); return ranges

def refresh(cfg):
    import urllib.request
    p=Path(cfg['seo_cache']); feeds={}
    for name,url in FEEDS.items():
        with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'CMAGINET-Defense/2.0'}),timeout=15) as r:
            raw=json.load(r)
        vals=[v.get('ipv4Prefix') or v.get('ipv6Prefix') for v in raw['prefixes']]
        feeds[name]=[str(ipaddress.ip_network(v)) for v in vals if v]
        if not feeds[name]: raise ValueError('Empty feed: '+name)
    p.parent.mkdir(parents=True,exist_ok=True); tmp=p.with_suffix('.v2tmp')
    tmp.write_text(json.dumps({'fetched_at':time.time(),'feeds':feeds})); os.replace(tmp,p)

def protected(cfg,ip):
    a=ipaddress.ip_address(ip)
    allow=networks(cfg['allowlist_file'])+networks('/etc/csf/csf.allow')
    allow+= [ipaddress.ip_network(v,strict=False) for v in cfg.get('protected_ips',[])]
    local=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'],timeout=5))
    if any(x.get('local')==ip for i in local for x in i.get('addr_info',[])): return 'LOCAL'
    if any(a in n for n in allow): return 'ALLOWLIST'
    cache=json.loads(Path(cfg['seo_cache']).read_text())
    if time.time()-cache['fetched_at']>cfg.get('seo_cache_hours',24)*3600 or set(cache['feeds'])!=set(FEEDS): raise ValueError('SEO cache missing/stale')
    for name,vals in cache['feeds'].items():
        if not vals: raise ValueError('Empty SEO feed')
        if any(a in ipaddress.ip_network(v) for v in vals): return name
    # DNS validation outside the reader; bounded subprocess timeout. Fail closed on resolver errors.
    code='''import socket,sys\nip=sys.argv[1]\ntry:\n h=socket.gethostbyaddr(ip)[0].lower().rstrip('.')\n if h.endswith(('.googlebot.com','.google.com','.search.msn.com','.applebot.apple.com')):\n  print('SEO' if ip in {x[4][0] for x in socket.getaddrinfo(h,None,socket.AF_INET)} else 'NO')\n else: print('NO')\nexcept socket.herror as e:\n if e.errno==1: print('NO')\n else: raise\n'''
    import sys
    result=subprocess.check_output([sys.executable,'-c',code,ip],timeout=4,text=True).strip()
    if result=='SEO': return 'SEO DNS'
    if result!='NO': raise ValueError('DNS uncertain')
    return None

def worker(cfg,jobs,apply):
    while True:
        ip,reason=jobs.get()
        try:
            p=protected(cfg,ip)
            if p: emit(ip=ip,status='PROTECTED',reason=p)
            elif not apply: emit(ip=ip,status='WOULD_BLOCK',reason=reason)
            else:
                r=subprocess.run(['csf','-td',ip,str(cfg['temporary_seconds']),'-p','80,443','in','CMAGINET_Defense_v2'],capture_output=True,text=True,timeout=30)
                if r.returncode: raise RuntimeError(r.stderr or r.stdout)
                emit(ip=ip,status='BLOCK_REQUESTED',reason=reason,output=r.stdout.strip()[:500])
        except Exception as e: emit(ip=ip,status='ERROR_NO_CONFIRMED_BLOCK',error=str(e))
        finally: jobs.task_done()

def main(cfg,apply):
    lock=open(cfg.get('lock_path','/run/cmaginet_defense.lock'),'a'); fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    ranges=ec_ranges(); starts=[r[0] for r in ranges]
    def is_ec(ip):
        x=int(ipaddress.ip_address(ip)); j=bisect.bisect_right(starts,x)-1
        return j>=0 and x<=ranges[j][1]
    jobs=queue.Queue(64); threading.Thread(target=worker,args=(cfg,jobs,apply),daemon=True).start()
    states={}; files={}; cooldown={}; next_scan=0; next_gc=0; first=True
    emit(status='START',apply=apply)
    while True:
        now=time.time(); bucket=int(now//10)
        if now>=next_scan:
            seen=set()
            for folder in cfg['log_dirs']:
                for entry in os.scandir(folder):
                    if entry.name.endswith(('.gz','-bytes_log','.zip')) or entry.is_symlink() or not entry.is_file(): continue
                    st=entry.stat(); key=(st.st_dev,st.st_ino); seen.add(key)
                    if key not in files and len(files)<512:
                        f=open(entry.path,'rb'); f.seek(0,2) if first else None; files[key]=f
            # Drain renamed files for one scan interval before closing, if at EOF.
            for key,f in list(files.items()):
                if key not in seen and f.tell()>=os.fstat(f.fileno()).st_size: f.close(); del files[key]
            first=False; next_scan=now+10
        for f in list(files.values()):
            if os.fstat(f.fileno()).st_size<f.tell(): f.seek(0)
            for _ in range(1000):
                pos=f.tell(); line=f.readline(16384)
                if not line: break
                if not line.endswith(b'\n'):
                    if len(line)<16384: f.seek(pos); break
                    # skip oversized record without storing it
                    while line and not line.endswith(b'\n'): line=f.readline(16384)
                    continue
                m=LOG.match(line)
                if not m: continue
                raw,stamp,method,path,status=m.groups()
                if status!=b'404' and method in (b'GET',b'HEAD') and STATIC.search(path): continue
                try:
                    ip=raw.decode('ascii'); a=ipaddress.IPv4Address(ip)
                    if not a.is_global: continue
                    ts=datetime.datetime.strptime(stamp.decode('ascii'),'%d/%b/%Y:%H:%M:%S %z').timestamp()
                except (ValueError,UnicodeError): continue
                if ts<now-300 or ts>now+5: continue
                if cooldown.get(ip,0)>now: continue
                if ip not in states:
                    if len(states)>=cfg.get('max_ips',10000): continue
                    states[ip]={}
                b=int(ts//10); d=states[ip]; v=d.setdefault(b,[0,0]); v[0]+=1; v[1]+=status==b'404'
                if v[0]%10 and status!=b'404': continue
                for k in list(d):
                    if k<bucket-29: del d[k]
                n10=d.get(bucket,[0,0])[0]; n60=sum(v[0] for k,v in d.items() if k>=bucket-5); n300=sum(v[0] for v in d.values()); e60=sum(v[1] for k,v in d.items() if k>=bucket-5)
                foreign=cfg['thresholds']['foreign']; local=cfg['thresholds']['EC']
                if not any(x>=y for x,y in zip((n10,n60,n300,e60),foreign)): continue
                thresholds=local if is_ec(ip) else foreign
                if any(x>=y for x,y in zip((n10,n60,n300,e60),thresholds)):
                    try: jobs.put_nowait((ip,{'10s':n10,'60s':n60,'300s':n300,'404_60s':e60})); cooldown[ip]=now+300; del states[ip]
                    except queue.Full: pass
        if now>=next_gc:
            for ip,d in list(states.items()):
                if not d or max(d)<bucket-29: del states[ip]
            cooldown={ip:t for ip,t in cooldown.items() if t>now}; next_gc=now+30
        time.sleep(1)

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--config',default='/etc/cmaginet_defense/config-v2.json'); p.add_argument('--apply',action='store_true'); p.add_argument('--refresh-seo',action='store_true'); args=p.parse_args(); cfg=json.loads(Path(args.config).read_text())
    if args.refresh_seo: refresh(cfg)
    else: main(cfg,args.apply)
