// SPDX-License-Identifier: Apache-2.0
// Independent Rust implementation. No Python/JS/reference calls.
// Build with rustc --edition=2021 -L native=<ICU78 link directory> independent.rs
use std::{collections::HashMap,env,ffi::c_void,fs,io::{self,BufRead,Write},ptr};

#[link(name="icuuc")]
extern "C" {
    fn u_getUnicodeVersion_78(version: *mut u8);
    fn u_getIntPropertyValue_78(c:i32, property:i32)->i32;
    fn u_charType_78(c:i32)->i8;
    fn u_hasBinaryProperty_78(c:i32, property:i32)->i8;
    fn unorm2_getNFCInstance_78(status:*mut i32)->*const c_void;
    fn unorm2_getNFKCInstance_78(status:*mut i32)->*const c_void;
    fn unorm2_normalize_78(normalizer:*const c_void, input:*const u16, len:i32,
        dest:*mut u16, cap:i32, status:*mut i32)->i32;
}

struct Engine { nfc:*const c_void, nfkc:*const c_void, lookup:HashMap<String,String> }
fn bad(s:&[u32])->Option<&'static str>{
    s.iter().find_map(|&c| {
        match c {
            0x61c|0x200e|0x200f|0x202a..=0x202e|0x2066..=0x2069=>Some("bidi_control"),
            0x2f|0x5c=>Some("path_separator"),
            0..=31|127..=159|0xd800..=0xdfff|0x2028|0x2029=>Some("forbidden_scalar"),
            _=>None
        }
    })
}
fn as_string(s:&[u32])->String { s.iter().map(|&n|char::from_u32(n).expect("scalar")).collect() }
fn scalars(s:&str)->Vec<u32>{s.chars().map(|c|c as u32).collect()}
fn decode(s:&str)->Vec<u32>{
    if s.is_empty(){return Vec::new();}
    s.split(',').map(|v|u32::from_str_radix(v,16).expect("hex field")).collect()
}
fn encode(s:&[u32])->String{s.iter().map(|x|format!("{:x}",x)).collect::<Vec<_>>().join(",")}
fn reply(v:&[&str])->String{v.join("\t")}
fn ok(s:&[u32])->String{format!("OK\t{}",encode(s))}
fn err(r:&str)->String{format!("ERR\t{}",r)}

impl Engine {
    fn new()->Self{
        let mut version=[0u8;4];
        unsafe{u_getUnicodeVersion_78(version.as_mut_ptr());}
        assert_eq!(&version[..2],&[17,0],"Unicode 17 required");
        let mut status=0i32;
        let nfc=unsafe{unorm2_getNFCInstance_78(&mut status)};
        assert!(status<=0 && !nfc.is_null());
        status=0;
        let nfkc=unsafe{unorm2_getNFKCInstance_78(&mut status)};
        assert!(status<=0 && !nfkc.is_null());
        let text=fs::read_to_string(env::var("IMTIDAD_TEST_MAP").expect("test map")).unwrap();
        let lookup=text.lines().filter(|x|!x.starts_with('#')&&!x.is_empty())
            .map(|x|{let (a,b)=x.split_once('\t').expect("fixture row");(a.to_string(),b.to_string())}).collect();
        Self{nfc,nfkc,lookup}
    }
    fn normalized(&self,s:&[u32],compat:bool)->Vec<u32>{
        let original=as_string(s);
        let input:Vec<u16>=original.encode_utf16().collect();
        let normalizer=if compat{self.nfkc}else{self.nfc};
        let mut status=0;
        // ICU preflight determines exact UTF-16 output size. U_BUFFER_OVERFLOW_ERROR=15.
        let n=unsafe{unorm2_normalize_78(normalizer,input.as_ptr(),input.len().try_into().unwrap(),ptr::null_mut(),0,&mut status)};
        assert!(n>=0 && (status<=0||status==15));
        let mut output=vec![0u16;n as usize+1];status=0;
        let actual=unsafe{unorm2_normalize_78(normalizer,input.as_ptr(),input.len().try_into().unwrap(),
            output.as_mut_ptr(),output.len().try_into().unwrap(),&mut status)};
        assert!(status<=0 && actual==n);
        scalars(&String::from_utf16(&output[..actual as usize]).unwrap())
    }
    fn alphabet(&self,n:u32)->bool{
        let c=n as i32;
        (unsafe{u_getIntPropertyValue_78(c,0x100a)==2 && (1..=5).contains(&u_charType_78(c))
            && u_hasBinaryProperty_78(c,5)==0}) && self.normalized(&[n],true)==vec![n]
    }
    fn follower(&self,n:u32)->bool{
        matches!(n,0x30..=0x39|0x660..=0x669|0x6f0..=0x6f9|0x2d|0x5f)||self.alphabet(n)
    }
    fn validity(&self,s:&[u32])->&'static str{
        if let Some(reason)=bad(s){return reason;}
        let v=self.normalized(s,false);
        if v.is_empty(){return "empty_extension";}
        if v.len()>32{return "length_after_nfc";}
        if !self.alphabet(v[0]){return "first_not_arabic_letter";}
        if v[1..].iter().any(|&n|!self.follower(n)){return "disallowed_follower";}
        "ok"
    }
    fn execute(&self,fields:&[&str])->String{
        let op=fields[0];let raw=decode(fields[1]);
        if op=="validate"{
            let reason=self.validity(&raw);
            return reply(&["OK",if reason=="ok"{"true"}else{"false"},reason]);
        }
        if op=="mime"{
            if self.validity(&raw)!="ok"{return reply(&["OK","~"]);}
            let key=as_string(&self.normalized(&raw,false));
            return self.lookup.get(&key).map_or_else(||reply(&["OK","~"]),|m|ok(&scalars(m)));
        }
        if let Some(reason)=bad(&raw){return err(reason);}
        if op=="normalize"{return ok(&self.normalized(&raw,false));}
        if op=="parse"{
            if let Some(i)=raw.iter().rposition(|&c|c==0x2e){
                if i>0 && i+1<raw.len(){
                    let name=&raw[..i];let ext=&raw[i+1..];let reason=self.validity(ext);
                    let valid=reason=="ok";
                    let canon=if valid{encode(&self.normalized(ext,false))}else{"~".to_owned()};
                    return reply(&["OK",if valid{"arabic_valid"}else{"outside_profile"},&encode(name),&encode(ext),&canon,&i.to_string(),reason]);
                }
            }
            return reply(&["OK","no_extension",&encode(&raw),"","~","~","no_eligible_dot"]);
        }
        if op=="render"{
            let ext=decode(fields[2]);let ctx=fields[3];
            if let Some(reason)=bad(&ext){return err(reason);}
            let arabic=self.validity(&ext)=="ok";
            let mut result=vec![0x2068];result.extend(&raw);
            if !ext.is_empty(){
                result.extend([0x2e,if arabic{0x2067}else{0x2068}]);
                if arabic&&ctx=="LTR"{result.push(0x200f);}
                result.extend(ext);result.push(0x2069);
            }
            result.push(0x2069);return ok(&result);
        }
        panic!("unknown operation: {}",op);
    }
}
fn main(){
    let engine=Engine::new();let stdin=io::stdin();let stdout=io::stdout();let mut out=stdout.lock();
    for line in stdin.lock().lines(){
        let line=line.expect("protocol read");
        let fields:Vec<&str>=line.split('\t').collect();
        writeln!(out,"{}",engine.execute(&fields)).unwrap();
    }
}
