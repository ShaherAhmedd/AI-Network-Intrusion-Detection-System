"""Step715: POPS benign archive acquisition/integrity preflight; metadata only."""
import argparse,hashlib,json,zipfile,struct
from collections import Counter
from datetime import datetime,timezone
from pathlib import Path,PurePosixPath
from nidps_step688_context_deep_network import require,sha

EXPECTED_MD5='fc2585e7c9dd00e8486f3300e99b087d'
def digests(p):
    md5=hashlib.md5();s=hashlib.sha256()
    with p.open('rb') as f:
        while chunk:=f.read(8*1024*1024):
            md5.update(chunk);s.update(chunk)
    return md5.hexdigest(),s.hexdigest()
def global_header(z,entry):
    with z.open(entry) as f:head=f.read(24)
    if head[:4]==b'\x0a\x0d\x0d\x0a':return {'format':'pcapng','linktype':None}
    modes={b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>',b'\x4d\x3c\xb2\xa1':'<',b'\xa1\xb2\x3c\x4d':'>'}
    if len(head)!=24 or head[:4] not in modes:return {'format':'unrecognized','linktype':None}
    major,minor,_,_,snap,network=struct.unpack(modes[head[:4]]+'HHiIII',head[4:24])
    return {'format':'pcap','linktype':network & 0xffff,'version':f'{major}.{minor}','snaplen':snap}
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',default='.')
    ap.add_argument('--archive',default=str(Path.home()/'Downloads/Benign Data.zip'));a=ap.parse_args()
    root=Path(a.root).resolve();archive=Path(a.archive).resolve();engine=root/'src/live_detection.py';before=sha(engine)
    require(archive.is_file(),'Benign Data.zip not found; wait for download to complete')
    print('=== STEP 715: POPS BENIGN ARCHIVE INTEGRITY / MANIFEST ===',flush=True)
    print('Read-only archive verification and global capture headers; NO packet records, extraction, scoring or training.',flush=True)
    size=archive.stat().st_size
    print('Verifying publisher MD5 and computing local SHA256:',size,'bytes',flush=True)
    md5,digest=digests(archive)
    require(md5==EXPECTED_MD5 and archive.stat().st_size==size,'Download incomplete or publisher MD5 mismatch')
    print('Publisher checksum: PASS',flush=True)
    items=[];extensions=Counter()
    with zipfile.ZipFile(archive) as z:
        for e in z.infolist():
            if e.is_dir():continue
            name=e.filename;path=PurePosixPath(name)
            require(not path.is_absolute() and '..' not in path.parts,'Suspicious archive member path')
            ext=path.suffix.lower();extensions[ext]+=1
            item={'entry':name,'bytes_uncompressed':e.file_size,'bytes_compressed':e.compress_size,'crc32':f'{e.CRC:08x}'}
            if ext in ('.pcap','.pcapng','.cap'):
                item.update(global_header(z,e))
            items.append(item)
    captures=[r for r in items if 'format' in r]
    print('FILE COUNTS:',dict(extensions),flush=True)
    print('CAPTURE FORMATS:',dict(Counter((r['format'],r['linktype']) for r in captures)),flush=True)
    print('CAPTURE ENTRIES:',len(captures),'UNCOMPRESSED BYTES:',sum(r['bytes_uncompressed'] for r in captures),flush=True)
    for r in captures[:20]:print(' ',r,flush=True)
    if len(captures)>20:print('Remaining entries listed in report.',flush=True)
    require(captures and sha(engine)==before,'No captures or original engine changed')
    out=root/'results/local_generalization/step715_pops_benign_archive_integrity'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out.mkdir(parents=True,exist_ok=False);rp=out/'report.json'
    rp.write_text(json.dumps({'research_only':True,'deployment_approved':False,'archive':str(archive),'archive_bytes':size,
        'publisher_md5':md5,'sha256':digest,'file_extension_counts':dict(extensions),'entries':items,
        'packet_records_read':False,'limitations':['Publisher MD5 verifies downloaded artifact consistency; it does not prove labels.',
          'Only ZIP directory metadata and capture global headers checked; no packet record inspection or source/session independence established.',
          'No extraction, replay, training, threshold or production changes.']},indent=2),encoding='utf-8')
    print('REPORT:',rp,flush=True);print('ARCHIVE PREFLIGHT COMPLETE.',flush=True)
if __name__=='__main__':main()
