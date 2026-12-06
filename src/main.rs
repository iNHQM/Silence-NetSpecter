//! Offline aggregate PCAP analysis: no endpoint identifiers, ports, payloads or network I/O.
use std::{env, fs::{File, OpenOptions}, io::{self, Read, Write}, path::Path};
const LIMIT: u64 = 128 * 1024 * 1024;
#[derive(Default, Debug)]
struct Stats { frames: u64, captured: u64, original: u64, truncated: u64, malformed: u64, ipv4: u64, ipv6: u64, arp: u64, other: u64, tcp: u64, udp: u64, icmp: u64, unclassified: u64, first: Option<u64>, last: Option<u64>, backwards: u64, max: u32, link: u32, sizes: [u64; 4] }
fn get(b: &[u8], p: usize, n: usize, le: bool) -> Option<u32> { let v=b.get(p..p.checked_add(n)?)?; if n>4 {return None;} let mut r=0u32; for (i,&x) in v.iter().enumerate() {let s=if le{i}else{n-1-i};r|=u32::from(x)<<(8*s);} Some(r) }
fn classify(b: &[u8], s: &mut Stats) {
    if s.link != 1 {s.other+=1;return;}
    let Some(mut kind)=get(b,12,2,false) else {s.malformed+=1;return;};
    let mut p=14usize;
    for _ in 0..2 {if kind==0x8100||kind==0x88a8 {let Some(k)=get(b,p+2,2,false) else{s.malformed+=1;return;};kind=k;p+=4;}else{break;}}
    let proto=match kind {
        0x0800=>{s.ipv4+=1;let Some(&h)=b.get(p) else{s.malformed+=1;return;};let ihl=usize::from(h&15)*4;if h>>4!=4||ihl<20||b.get(p..p+ihl).is_none(){s.malformed+=1;return;}b.get(p+9).copied()},
        0x86dd=>{s.ipv6+=1;if b.get(p..p+40).is_none()||b[p]>>4!=6{s.malformed+=1;return;}b.get(p+6).copied()},
        0x0806=>{s.arp+=1;return;},_=>{s.other+=1;return;}
    };
    match proto {Some(6)=>s.tcp+=1,Some(17)=>s.udp+=1,Some(1|58)=>s.icmp+=1,_=>s.unclassified+=1}
}
fn parse(b:&[u8])->Result<Stats,String>{
    if b.len()<24{return Err("Truncated PCAP header".into());}
    let (le,nano)=match &b[..4]{[0xd4,0xc3,0xb2,0xa1]=>(true,false),[0xa1,0xb2,0xc3,0xd4]=>(false,false),[0x4d,0x3c,0xb2,0xa1]=>(true,true),[0xa1,0xb2,0x3c,0x4d]=>(false,true),_=>return Err("Unsupported format: classic PCAP only, not PCAPNG".into())};
    let g=|p,n|get(b,p,n,le).ok_or_else(||"Truncated record".to_string());
    if g(4,2)?!=2||g(6,2)?!=4{return Err("Unsupported PCAP version".into());}
    let snap=g(16,4)?;if snap==0{return Err("Invalid snapshot length".into());}
    let mut s=Stats{link:g(20,4)?&0xffff,..Stats::default()};let mut p=24usize;let base=if nano{1_000_000_000u32}else{1_000_000u32};
    while p<b.len(){if b.len()-p<16{return Err("Truncated packet record header".into());}let sec=g(p,4)?;let frac=g(p+4,4)?;let cap=g(p+8,4)?;let orig=g(p+12,4)?;p+=16;
        if cap>snap||cap>orig||frac>=base{return Err("Invalid capture record lengths or timestamp".into());}
        let end=p.checked_add(cap as usize).ok_or("Length overflow")?;let data=b.get(p..end).ok_or("Truncated packet bytes")?;
        let t=u64::from(sec)*1_000_000_000+u64::from(frac)*if nano{1}else{1000};if let Some(prev)=s.last{if t<prev{s.backwards+=1;}}if s.first.is_none(){s.first=Some(t);}s.last=Some(t);s.frames+=1;s.captured+=u64::from(cap);s.original+=u64::from(orig);if cap<orig{s.truncated+=1;}s.max=s.max.max(orig);let bucket=match orig{0..=63=>0,64..=511=>1,512..=1518=>2,_=>3};s.sizes[bucket]+=1;classify(data,&mut s);p=end;
    }Ok(s)
}
fn report(path:&Path,s:&Stats)->io::Result<()>{
    let mut f=OpenOptions::new().write(true).create_new(true).open(path)?;
    let elapsed=match(s.first,s.last){(Some(a),Some(b)) if b>=a=>format!("{:.3} s",(b-a)as f64/1e9),_=>"N/A".into()};
    let head=r#"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Silence NetSpecter</title><style>body{background:#09090b;color:#fafafa;font:16px system-ui;margin:5vw;max-width:1100px}h1{font-size:2.4rem}section{border:1px solid #333;padding:24px;border-radius:16px;margin:16px 0;animation:appear .35s ease}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #333}small{color:#aaa}meter{width:100%;height:20px}@keyframes appear{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}@media(prefers-reduced-motion:reduce){section{animation:none}}</style><h1>&#128225; Silence / NetSpecter</h1><small>OFFLINE AGGREGATE CAPTURE ANALYSIS</small>"#;
    write!(f,"{}<section><h2>Capture overview</h2><p>Frames: {} | Captured bytes: {} | Original bytes: {}</p><p>First-to-last duration: {} | Max original frame: {} bytes | Link type: {}</p><p>Truncated frames: {} | Malformed / incomplete link headers: {} | Backward timestamps: {}</p></section>",head,s.frames,s.captured,s.original,elapsed,s.max,s.link,s.truncated,s.malformed,s.backwards)?;
    write!(f,"<section><h2>Protocol indicators</h2><p>IPv4: {} | IPv6: {} | ARP: {} | Other/unclassified link type: {}</p><p>TCP header indicator: {} | UDP: {} | ICMP: {} | Other next-header values: {}</p></section><section><h2>Original frame sizes</h2>",s.ipv4,s.ipv6,s.arp,s.other,s.tcp,s.udp,s.icmp,s.unclassified)?;
    for (label,count) in ["0–63","64–511","512–1518","1519+"].iter().zip(s.sizes.iter()){write!(f,"<p>{} bytes — {}<br><meter min=0 max={} value={}></meter></p>",label,count,s.frames.max(1),count)?;}
    write!(f,"</section><section>Classic PCAP only. Ethernet headers (up to two VLAN tags); IPv6 extension chains are not followed. Protocol values are header indicators, not validated transport sessions. No addresses, ports, packet payloads, live capture, or remote queries. Silence / MIT.</section></html>")?;f.flush()
}
fn run()->Result<(),String>{let mut a=env::args_os().skip(1);let target=if let Some(x)=a.next(){x}else{print!("Target PCAP File : ");io::stdout().flush().map_err(|e|e.to_string())?;let mut x=String::new();io::stdin().read_line(&mut x).map_err(|e|e.to_string())?;x.trim_end_matches(&['\r','\n'][..]).into()};let out=a.next().unwrap_or_else(||"netspecter-report.html".into());let f=File::open(&target).map_err(|e|e.to_string())?;let mut b=Vec::new();f.take(LIMIT+1).read_to_end(&mut b).map_err(|e|e.to_string())?;if b.len()as u64>LIMIT{return Err("File limit: 128 MiB".into());}let s=parse(&b)?;report(Path::new(&out),&s).map_err(|e|format!("Report: {} (choose a new filename)",e))?;println!("Report saved: {}",Path::new(&out).display());Ok(())}
fn main(){if let Err(e)=run(){eprintln!("{}",e);std::process::exit(1);}}
#[cfg(test)]mod tests{use super::*;fn fixture()->Vec<u8>{let mut b=vec![0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0];b.extend(65535u32.to_le_bytes());b.extend(1u32.to_le_bytes());let mut pkt=[0u8;34];pkt[12]=8;pkt[14]=0x45;pkt[23]=6;for v in [1u32,0,34,60]{b.extend(v.to_le_bytes());}b.extend(pkt);b}
#[test]fn valid(){let s=parse(&fixture()).unwrap();assert_eq!((s.frames,s.ipv4,s.tcp,s.truncated),(1,1,1,1));}
#[test]fn rejects_truncation(){let mut b=fixture();b.pop();assert!(parse(&b).is_err());}
#[test]fn rejects_bad_version(){let mut b=fixture();b[4]=3;assert!(parse(&b).is_err());}
#[test]fn rejects_bad_lengths(){let mut b=fixture();b[36]=1;assert!(parse(&b).is_err());}
#[test]fn empty_capture(){let mut b=fixture();b.truncate(24);assert_eq!(parse(&b).unwrap().frames,0);}
#[test]fn big_endian(){let b=[0xa1,0xb2,0xc3,0xd4,0,2,0,4,0,0,0,0,0,0,0,0,0,0,0xff,0xff,0,0,0,1];assert_eq!(parse(&b).unwrap().link,1);}}
