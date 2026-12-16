#!/usr/bin/env python3
"""Local operator attestation. Keep the key outside model and repository access."""
import argparse,json,os,stat
from pathlib import Path
from gate_review import make_attestation

def read_key(path):
    p=Path(path)
    if p.is_symlink() or any(q.is_symlink() for q in p.parents):raise ValueError('key symlink denied')
    st=p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size>1024:raise ValueError('invalid key file')
    if os.name=='posix' and st.st_mode&0o077:raise ValueError('key must be private (chmod 600)')
    key=p.read_bytes()
    if len(key)<32:raise ValueError('key too short')
    return key

def main():
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('packet');p.add_argument('reviewer');p.add_argument('key_path');p.add_argument('--confirm-human-approval',action='store_true');a=p.parse_args()
    if not a.confirm_human_approval:raise ValueError('human confirmation required')
    packet=json.loads(Path(a.packet).read_text());print(json.dumps(make_attestation(packet,a.root,a.reviewer,read_key(a.key_path)),ensure_ascii=False,indent=2))
if __name__=='__main__':main()
