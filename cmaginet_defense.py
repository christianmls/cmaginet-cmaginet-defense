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

    # Reverse DNS verification using explicit DNS response codes.
    def dns_query(args):
        result = subprocess.run(
            ['dig'] + args + [
                '+time=2', '+tries=1',
                '+noall', '+comments', '+answer'
            ],
            capture_output=True,
            text=True,
            timeout=5
        )

        match = re.search(
            r'status:\s*([A-Z]+)',
            result.stdout
        )

        if result.returncode != 0 or not match:
            raise ValueError('DNS query failed')

        status = match.group(1)

        if status not in ('NOERROR', 'NXDOMAIN'):
            raise ValueError('DNS status: ' + status)

        return status, result.stdout

    status, answer = dns_query(['-x', ip])

    if status == 'NXDOMAIN':
        return None

    hosts = re.findall(
        r'^\S+\s+\d+\s+IN\s+PTR\s+(\S+)',
        answer,
        re.MULTILINE
    )

    if not hosts:
        return None

    suffixes = (
        '.googlebot.com',
        '.google.com',
        '.search.msn.com',
        '.applebot.apple.com'
    )

    for host in hosts:
        host = host.rstrip('.').lower()

        if not host.endswith(suffixes):
            continue

        forward_status, forward = dns_query([host, 'A'])

        addresses = re.findall(
            r'^\S+\s+\d+\s+IN\s+A\s+(\S+)',
            forward,
            re.MULTILINE
        )

        if forward_status == 'NOERROR' and ip in addresses:
            return 'SEO DNS'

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
    states={}; files={}; cooldown={}; next_scan=0; next_gc=0; first=True; processed=0; last_health=time.time()
    emit(status='START',apply=apply)
    while True:
        now=time.time(); bucket=int(now//10)
        if now>=next_scan:
            seen=set()
            for folder in cfg['log_dirs']:
                for root, dirs, names in os.walk(folder, followlinks=False):
                    for name in names:
                        if name.endswith(('.gz','bytes_log','.zip','.bz2','.xz')):
                            continue
                        path=os.path.join(root,name)