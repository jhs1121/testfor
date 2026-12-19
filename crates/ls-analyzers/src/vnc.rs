use ls_core::{AnalyzerGroup,AnalyzerMeta,ModuleResult,Result};
use ls_db::SessionDb;
use serde_json::json;

use crate::result;

#[derive(Clone,Debug)]
struct VncPixelFormat{bpp:usize,big_endian:bool,true_color:bool,rmax:u32,gmax:u32,bmax:u32,rshift:u32,gshift:u32,bshift:u32}

#[derive(Clone,Debug)]
struct VncServerInit{width:usize,height:usize,format:VncPixelFormat,messages_start:usize,name:String}

fn be16(b:&[u8],o:usize)->u16{u16::from_be_bytes([b[o],b[o+1]])}
fn be32(b:&[u8],o:usize)->u32{u32::from_be_bytes([b[o],b[o+1],b[o+2],b[o+3]])}

fn parse_pixel_format_bytes(b:&[u8],p:usize)->Option<VncPixelFormat>{
    if p+16>b.len(){return None}
    let bpp=b[p] as usize;let depth=b[p+1];let big_endian=b[p+2]!=0;let true_color=b[p+3]!=0;
    if ![8,16,24,32].contains(&bpp)||depth as usize>bpp||!true_color{return None}
    let rmax=be16(b,p+4) as u32;let gmax=be16(b,p+6) as u32;let bmax=be16(b,p+8) as u32;
    let rshift=b[p+10] as u32;let gshift=b[p+11] as u32;let bshift=b[p+12] as u32;
    if rmax==0||gmax==0||bmax==0||rshift>=32||gshift>=32||bshift>=32{return None}
    if ![rmax,gmax,bmax].iter().all(|m|m&(m+1)==0){return None}
    Some(VncPixelFormat{bpp,big_endian,true_color,rmax,gmax,bmax,rshift,gshift,bshift})
}

fn scan_client_pixel_format(client:&[u8])->Option<VncPixelFormat>{
    // SetPixelFormat is type 0, three padding bytes, then the same 16-byte
    // pixel-format structure used in ServerInit. Use the first plausible one;
    // handshake/version bytes almost never contain that tightly constrained shape.
    for i in 0..client.len().saturating_sub(19){
        if client[i]==0&&client[i+1..i+4].iter().all(|x|*x==0){
            if let Some(fmt)=parse_pixel_format_bytes(client,i+4){return Some(fmt)}
        }
    }
    None
}

fn parse_server_init_at(b:&[u8],off:usize)->Option<VncServerInit>{
    if off+24>b.len(){return None}
    let width=be16(b,off) as usize;let height=be16(b,off+2) as usize;
    if !(16..=7680).contains(&width)||!(16..=4320).contains(&height)||width*height>12_000_000{return None}
    let p=off+4;
    let format=parse_pixel_format_bytes(b,p)?;
    let VncPixelFormat{bpp,big_endian,true_color,rmax,gmax,bmax,rshift,gshift,bshift}=format.clone();
    let name_len=be32(b,p+16) as usize;
    if name_len>4096||p+20+name_len>b.len(){return None}
    let name=String::from_utf8_lossy(&b[p+20..p+20+name_len]).to_string();
    Some(VncServerInit{width,height,format:VncPixelFormat{bpp,big_endian,true_color,rmax,gmax,bmax,rshift,gshift,bshift},messages_start:p+20+name_len,name})
}

fn find_server_init(b:&[u8])->Option<VncServerInit>{
    if !b.starts_with(b"RFB "){return None}
    // First prefer the normal post-handshake positions, then scan a small
    // window so VNC-auth/challenge variants still line up. The pixel-format
    // sanity checks make accidental matches very unlikely.
    let mut candidates=(12..b.len().min(256)).filter_map(|off|parse_server_init_at(b,off)).collect::<Vec<_>>();
    candidates.sort_by_key(|x|x.messages_start);
    candidates.into_iter().next()
}

fn read_pixel(data:&[u8],pos:usize,fmt:&VncPixelFormat)->Option<u32>{
    let bytes=fmt.bpp/8;
    let raw=data.get(pos..pos+bytes)?;
    let v=match (bytes,fmt.big_endian){
        (1,_)=>raw[0] as u32,
        (2,true)=>u16::from_be_bytes([raw[0],raw[1]]) as u32,
        (2,false)=>u16::from_le_bytes([raw[0],raw[1]]) as u32,
        (3,true)=>((raw[0] as u32)<<16)|((raw[1] as u32)<<8)|raw[2] as u32,
        (3,false)=>((raw[2] as u32)<<16)|((raw[1] as u32)<<8)|raw[0] as u32,
        (4,true)=>u32::from_be_bytes([raw[0],raw[1],raw[2],raw[3]]),
        (4,false)=>u32::from_le_bytes([raw[0],raw[1],raw[2],raw[3]]),
        _=>return None,
    };
    Some(v)
}

fn rgb_pixel(v:u32,fmt:&VncPixelFormat)->(u8,u8,u8){
    if !fmt.true_color{let g=(v&0xff) as u8;return (g,g,g)}
    let scale=|shift:u32,max:u32|(((v>>shift)&max)*255/max.max(1)) as u8;
    (scale(fmt.rshift,fmt.rmax),scale(fmt.gshift,fmt.gmax),scale(fmt.bshift,fmt.bmax))
}

fn copy_rect(canvas:&mut Vec<u8>,width:usize,height:usize,x:usize,y:usize,w:usize,h:usize,sx:usize,sy:usize){
    if x>=width||y>=height||sx>=width||sy>=height{return}
    let w=w.min(width-x).min(width-sx);let h=h.min(height-y).min(height-sy);
    let mut tmp=Vec::with_capacity(w*h*3);
    for row in 0..h{
        let start=((sy+row)*width+sx)*3;let end=start+w*3;
        if end<=canvas.len(){tmp.extend_from_slice(&canvas[start..end])}
    }
    for row in 0..h{
        let dst=((y+row)*width+x)*3;let src=row*w*3;
        if dst+w*3<=canvas.len()&&src+w*3<=tmp.len(){canvas[dst..dst+w*3].copy_from_slice(&tmp[src..src+w*3])}
    }
}

fn put_rgb(canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,color:(u8,u8,u8)){
    if x<width&&y<height{let i=(y*width+x)*3;if i+3<=canvas.len(){canvas[i..i+3].copy_from_slice(&[color.0,color.1,color.2])}}
}

fn fill_rgb(canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize,color:(u8,u8,u8)){
    if x>=width||y>=height{return}
    let w=w.min(width-x);let h=h.min(height-y);
    for row in 0..h{for col in 0..w{put_rgb(canvas,width,height,x+col,y+row,color)}}
}

fn write_raw_pixels(canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize,data:&[u8],fmt:&VncPixelFormat)->bool{
    let bpp=fmt.bpp/8;if bpp==0||data.len()<w*h*bpp{return false}
    for row in 0..h{for col in 0..w{
        if let Some(v)=read_pixel(data,(row*w+col)*bpp,fmt){put_rgb(canvas,width,height,x+col,y+row,rgb_pixel(v,fmt))}
    }}
    true
}

fn cpixel_width(fmt:&VncPixelFormat)->usize{
    // ZRLE compresses the common 32bpp/depth<=24 formats to three bytes when
    // one byte carries no color information.
    if fmt.true_color&&fmt.bpp==32{
        let bits=|m:u32|32-m.leading_zeros();
        let hi=[(fmt.rshift,bits(fmt.rmax)),(fmt.gshift,bits(fmt.gmax)),(fmt.bshift,bits(fmt.bmax))].iter().map(|(s,n)|s+n).max().unwrap_or(0);
        let lo=[fmt.rshift,fmt.gshift,fmt.bshift].into_iter().min().unwrap_or(0);
        if hi<=24||lo>=8{return 3}
    }
    fmt.bpp/8
}

fn read_cpixel(data:&[u8],pos:usize,fmt:&VncPixelFormat)->Option<u32>{
    let bytes=fmt.bpp/8;let clen=cpixel_width(fmt);
    if clen==bytes{return read_pixel(data,pos,fmt)}
    if clen!=3||bytes!=4{return None}
    let c=data.get(pos..pos+3)?;
    let bits=|m:u32|32-m.leading_zeros();
    let hi=[(fmt.rshift,bits(fmt.rmax)),(fmt.gshift,bits(fmt.gmax)),(fmt.bshift,bits(fmt.bmax))].iter().map(|(s,n)|s+n).max().unwrap_or(0);
    let lo=[fmt.rshift,fmt.gshift,fmt.bshift].into_iter().min().unwrap_or(0);
    // Per spec, least-significant three bytes win in the ambiguous case.
    let use_low3=hi<=24||lo<8;
    let full=if fmt.big_endian{
        if use_low3{[0,c[0],c[1],c[2]]}else{[c[0],c[1],c[2],0]}
    }else if use_low3{[c[0],c[1],c[2],0]}else{[0,c[0],c[1],c[2]]};
    read_pixel(&full,0,fmt)
}

fn read_full_pixel_color(data:&[u8],pos:usize,fmt:&VncPixelFormat)->Option<((u8,u8,u8),usize)>{
    let bpp=fmt.bpp/8;let v=read_pixel(data,pos,fmt)?;Some((rgb_pixel(v,fmt),bpp))
}

fn decode_hextile_rect(server:&[u8],start:usize,fmt:&VncPixelFormat,canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize)->Option<usize>{
    let bpp=fmt.bpp/8;let mut pos=start;let mut bg=None;let mut fg=None;
    for ty in (0..h).step_by(16){
        let th=(h-ty).min(16);
        for tx in (0..w).step_by(16){
            let tw=(w-tx).min(16);
            let mask=*server.get(pos)?;pos+=1;
            if mask&1!=0{
                let need=tw*th*bpp;if pos+need>server.len(){return None}
                write_raw_pixels(canvas,width,height,x+tx,y+ty,tw,th,&server[pos..pos+need],fmt);
                pos+=need;bg=None;fg=None;continue
            }
            if mask&2!=0{
                let (color,n)=read_full_pixel_color(server,pos,fmt)?;pos+=n;bg=Some(color);
            }
            let bgc=bg?;
            fill_rgb(canvas,width,height,x+tx,y+ty,tw,th,bgc);
            if mask&4!=0{
                let (color,n)=read_full_pixel_color(server,pos,fmt)?;pos+=n;fg=Some(color);
            }
            if mask&8!=0{
                let nsub=*server.get(pos)? as usize;pos+=1;
                for _ in 0..nsub{
                    let color=if mask&16!=0{let (color,n)=read_full_pixel_color(server,pos,fmt)?;pos+=n;color}else{fg?};
                    let xy=*server.get(pos)?;let wh=*server.get(pos+1)?;pos+=2;
                    let sx=(xy>>4) as usize;let sy=(xy&15) as usize;
                    let sw=(wh>>4) as usize+1;let sh=(wh&15) as usize+1;
                    fill_rgb(canvas,width,height,x+tx+sx,y+ty+sy,sw.min(tw.saturating_sub(sx)),sh.min(th.saturating_sub(sy)),color);
                }
            }
            if mask&16!=0{fg=None}
        }
    }
    Some(pos)
}

fn inflate_continuous(dec:&mut flate2::Decompress,input:&[u8],cap:usize)->Option<Vec<u8>>{
    let mut out=vec![0u8;cap.min(64*1024*1024)];let mut inoff=0usize;let mut outoff=0usize;
    while inoff<input.len()&&outoff<out.len(){
        let bi=dec.total_in();let bo=dec.total_out();
        let status=dec.decompress(&input[inoff..],&mut out[outoff..],flate2::FlushDecompress::None).ok()?;
        let consumed=(dec.total_in()-bi) as usize;let produced=(dec.total_out()-bo) as usize;
        inoff+=consumed;outoff+=produced;
        if status==flate2::Status::StreamEnd||(consumed==0&&produced==0){break}
    }
    if inoff!=input.len(){return None}
    out.truncate(outoff);Some(out)
}

fn tight_888(fmt:&VncPixelFormat)->bool{
    fmt.true_color&&fmt.bpp==32&&fmt.rmax==255&&fmt.gmax==255&&fmt.bmax==255&&fmt.rshift==16&&fmt.gshift==8&&fmt.bshift==0
}

fn read_tpixel_color(data:&[u8],pos:usize,fmt:&VncPixelFormat)->Option<((u8,u8,u8),usize)>{
    if tight_888(fmt){
        let c=data.get(pos..pos+3)?;return Some(((c[0],c[1],c[2]),3))
    }
    read_full_pixel_color(data,pos,fmt)
}

fn tight_compact_len(data:&[u8],pos:&mut usize)->Option<usize>{
    let mut out=0usize;let mut shift=0usize;
    for i in 0..3{
        let b=*data.get(*pos)? as usize;*pos+=1;
        out|=(b&0x7f)<<shift;
        if b&0x80==0{return Some(out)}
        shift=if i==0{7}else{14};
    }
    None
}

fn write_tight_copy(data:&[u8],fmt:&VncPixelFormat,canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize)->bool{
    let mut pos=0usize;
    for row in 0..h{for col in 0..w{
        let Some((color,n))=read_tpixel_color(data,pos,fmt)else{return false};pos+=n;
        put_rgb(canvas,width,height,x+col,y+row,color);
    }}
    true
}

fn write_tight_gradient(data:&[u8],fmt:&VncPixelFormat,canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize)->bool{
    if w>2048{return false}
    let mut prev=vec![0u8;w*3];let mut cur=vec![0u8;w*3];let mut pos=0usize;
    for row in 0..h{
        for col in 0..w{
            let diff=if tight_888(fmt){
                let Some(c)=data.get(pos..pos+3)else{return false};pos+=3;(c[0],c[1],c[2])
            }else{
                let n=fmt.bpp/8;let Some(v)=read_pixel(data,pos,fmt)else{return false};pos+=n;rgb_pixel(v,fmt)
            };
            let mut pix=[0u8;3];
            for c in 0..3{
                let dv=[diff.0,diff.1,diff.2][c];
                let val=if col==0{
                    dv.wrapping_add(prev[c])
                }else{
                    let left=cur[(col-1)*3+c] as i32;let up=prev[col*3+c] as i32;let ul=prev[(col-1)*3+c] as i32;
                    let est=(up+left-ul).clamp(0,255) as u8;
                    dv.wrapping_add(est)
                };
                pix[c]=val;cur[col*3+c]=val;
            }
            put_rgb(canvas,width,height,x+col,y+row,(pix[0],pix[1],pix[2]));
        }
        std::mem::swap(&mut prev,&mut cur);
    }
    true
}

fn decode_tight_rect(server:&[u8],start:usize,fmt:&VncPixelFormat,canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize,zstreams:&mut [flate2::Decompress])->Option<usize>{
    if w>2048{return None}
    let mut pos=start;let ctl=*server.get(pos)?;pos+=1;
    for i in 0..4{if ctl&(1<<i)!=0&&i<zstreams.len(){zstreams[i]=flate2::Decompress::new(true)}}
    let mode=ctl>>4;
    if mode==8{
        let Some((color,n))=read_tpixel_color(server,pos,fmt)else{return None};pos+=n;
        fill_rgb(canvas,width,height,x,y,w,h,color);return Some(pos)
    }
    if mode==9{
        let len=tight_compact_len(server,&mut pos)?;
        if len>64*1024*1024||pos+len>server.len(){return None}
        let jpeg=&server[pos..pos+len];pos+=len;
        let img=image::load_from_memory_with_format(jpeg,image::ImageFormat::Jpeg).ok()?.to_rgb8();
        for row in 0..h.min(img.height() as usize){for col in 0..w.min(img.width() as usize){
            let p=img.get_pixel(col as u32,row as u32);put_rgb(canvas,width,height,x+col,y+row,(p[0],p[1],p[2]));
        }}
        return Some(pos)
    }
    if mode>9{return None}
    let explicit=mode&4!=0;let stream_id=(mode&3) as usize;
    let mut filter=0u8;let mut palette=Vec::new();
    if explicit{
        filter=*server.get(pos)?;pos+=1;
        if filter>2{return None}
        if filter==1{
            let ncolors=*server.get(pos)? as usize+1;pos+=1;
            for _ in 0..ncolors{
                let Some((color,n))=read_tpixel_color(server,pos,fmt)else{return None};pos+=n;palette.push(color);
            }
        }
    }
    let tbytes=if tight_888(fmt){3}else{fmt.bpp/8};
    let rowbytes=if !palette.is_empty(){
        if palette.len()<=2{(w+7)/8}else{w}
    }else{w*tbytes};
    let expected=h*rowbytes;
    let filtered;
    if expected<12{
        if pos+expected>server.len(){return None}
        filtered=server[pos..pos+expected].to_vec();pos+=expected;
    }else{
        let len=tight_compact_len(server,&mut pos)?;
        if len>64*1024*1024||pos+len>server.len(){return None}
        let comp=&server[pos..pos+len];pos+=len;
        if stream_id>=zstreams.len(){return None}
        let Some(raw)=inflate_continuous(&mut zstreams[stream_id],comp,expected+16)else{return None};
        if raw.len()<expected{return None}
        filtered=raw;
    }
    let data=&filtered[..expected.min(filtered.len())];
    let ok=if !palette.is_empty(){
        if palette.len()<=2{
            let rb=(w+7)/8;if data.len()<rb*h{return None}
            for row in 0..h{for col in 0..w{
                let byte=data[row*rb+col/8];let idx=((byte>>(7-(col%8)))&1) as usize;
                if idx>=palette.len(){return None}
                put_rgb(canvas,width,height,x+col,y+row,palette[idx]);
            }}
        }else{
            if data.len()<w*h{return None}
            for row in 0..h{for col in 0..w{
                let idx=data[row*w+col] as usize;if idx>=palette.len(){return None}
                put_rgb(canvas,width,height,x+col,y+row,palette[idx]);
            }}
        }
        true
    }else if explicit&&filter==2{write_tight_gradient(data,fmt,canvas,width,height,x,y,w,h)}else{write_tight_copy(data,fmt,canvas,width,height,x,y,w,h)};
    if !ok{return None}
    Some(pos)
}

fn zrle_run_length(z:&[u8],pos:&mut usize)->Option<usize>{
    let mut n=0usize;
    loop{
        let v=*z.get(*pos)? as usize;*pos+=1;n+=v;
        if v!=255{break}
        if n>16*1024*1024{return None}
    }
    Some(n+1)
}

fn decode_zrle_rect(z:&[u8],fmt:&VncPixelFormat,canvas:&mut [u8],width:usize,height:usize,x:usize,y:usize,w:usize,h:usize)->bool{
    let cbytes=cpixel_width(fmt);if cbytes==0{return false}
    let mut pos=0usize;
    for ty in (0..h).step_by(64){
        let th=(h-ty).min(64);
        for tx in (0..w).step_by(64){
            let tw=(w-tx).min(64);let target=tw*th;
            let Some(&sub)=z.get(pos)else{return false};pos+=1;
            let rle=sub&0x80!=0;let palsize=(sub&0x7f) as usize;
            let readcp=|p:usize|->Option<(u32,(u8,u8,u8))>{
                let v=read_cpixel(z,p,fmt)?;Some((v,rgb_pixel(v,fmt)))
            };
            if !rle&&palsize==0{
                for row in 0..th{for col in 0..tw{
                    let pp=pos;pos+=cbytes;
                    let Some((_,color))=readcp(pp)else{return false};
                    put_rgb(canvas,width,height,x+tx+col,y+ty+row,color);
                }}
                continue
            }
            if !rle&&palsize==1{
                let pp=pos;pos+=cbytes;
                let Some((_,color))=readcp(pp)else{return false};
                fill_rgb(canvas,width,height,x+tx,y+ty,tw,th,color);continue
            }
            if !rle&&(2..=16).contains(&palsize){
                let need=palsize*cbytes;if pos+need>z.len(){return false}
                let mut pal=Vec::new();
                for i in 0..palsize{let Some((_,color))=readcp(pos+i*cbytes)else{return false};pal.push(color)}
                pos+=need;
                let bits=if palsize==2{1}else if palsize<=4{2}else{4};
                let rowbytes=(tw*bits+7)/8;
                if pos+rowbytes*th>z.len(){return false}
                for row in 0..th{
                    let rb=&z[pos+row*rowbytes..pos+(row+1)*rowbytes];
                    for col in 0..tw{
                        let bit=col*bits;let byte=rb[bit/8];let shift=8-bits-(bit%8);
                        let idx=((byte>>shift)&((1<<bits)-1)) as usize;
                        if idx>=pal.len(){return false}
                        put_rgb(canvas,width,height,x+tx+col,y+ty+row,pal[idx]);
                    }
                }
                pos+=rowbytes*th;continue
            }
            if sub==128{
                let mut done=0usize;
                while done<target{
                    let pp=pos;pos+=cbytes;
                    let Some((_,color))=readcp(pp)else{return false};
                    let Some(run)=zrle_run_length(z,&mut pos)else{return false};
                    for _ in 0..run{
                        if done>=target{return false}
                        let row=done/tw;let col=done%tw;put_rgb(canvas,width,height,x+tx+col,y+ty+row,color);done+=1;
                    }
                }
                continue
            }
            if rle&&palsize>=2{
                let need=palsize*cbytes;if pos+need>z.len(){return false}
                let mut pal=Vec::new();
                for i in 0..palsize{let Some((_,color))=readcp(pos+i*cbytes)else{return false};pal.push(color)}
                pos+=need;let mut done=0usize;
                while done<target{
                    let Some(&ib)=z.get(pos)else{return false};pos+=1;
                    let idx=(ib&0x7f) as usize;if idx>=pal.len(){return false}
                    let run=if ib&0x80==0{1}else{let Some(n)=zrle_run_length(z,&mut pos)else{return false};n};
                    for _ in 0..run{
                        if done>=target{return false}
                        let row=done/tw;let col=done%tw;put_rgb(canvas,width,height,x+tx+col,y+ty+row,pal[idx]);done+=1;
                    }
                }
                continue
            }
            return false
        }
    }
    true
}

fn parse_vnc_framebuffer(server:&[u8],init:&VncServerInit)->(Vec<u8>,serde_json::Value){
    let width=init.width;let height=init.height;
    let mut canvas=vec![0u8;width*height*3];
    let mut pos=init.messages_start;
    let bpp=init.format.bpp/8;
    let mut updates=0usize;let mut rectangles=0usize;let mut raw_rectangles=0usize;let mut copy_rectangles=0usize;let mut compressed_rectangles=0usize;let mut cut_texts=Vec::new();
    let mut zlibdec=flate2::Decompress::new(true);let mut zrledec=flate2::Decompress::new(true);
    let mut tightdec=(0..4).map(|_|flate2::Decompress::new(true)).collect::<Vec<_>>();
    let mut unsupported=std::collections::BTreeMap::<i32,usize>::new();
    let mut incomplete=false;
    'messages: while pos<server.len(){
        let typ=server[pos];pos+=1;
        match typ{
            0=>{
                if pos+3>server.len(){incomplete=true;break}
                let nrects=be16(server,pos+1) as usize;pos+=3;
                updates+=1;
                for _ in 0..nrects{
                    if pos+12>server.len(){incomplete=true;break 'messages}
                    let x=be16(server,pos) as usize;let y=be16(server,pos+2) as usize;
                    let w=be16(server,pos+4) as usize;let h=be16(server,pos+6) as usize;
                    let enc=be32(server,pos+8) as i32;pos+=12;rectangles+=1;
                    if x>=width||y>=height{continue}
                    let w=w.min(width-x);let h=h.min(height-y);
                    match enc{
                        0=>{
                            raw_rectangles+=1;
                            let available=server.len().saturating_sub(pos);
                            let need=w*h*bpp;
                            let rows=(available/bpp.max(1)/w.max(1)).min(h);
                            if rows>0{write_raw_pixels(&mut canvas,width,height,x,y,w,rows,&server[pos..], &init.format);}
                            if available<need{incomplete=true;pos=server.len();break 'messages}
                            pos+=need;
                        }
                        1=>{
                            if pos+4>server.len(){incomplete=true;break 'messages}
                            let sx=be16(server,pos) as usize;let sy=be16(server,pos+2) as usize;pos+=4;
                            copy_rect(&mut canvas,width,height,x,y,w,h,sx,sy);copy_rectangles+=1;
                        }
                        2=>{
                            compressed_rectangles+=1;
                            if pos+4+bpp>server.len(){incomplete=true;break 'messages}
                            let nsub=be32(server,pos) as usize;pos+=4;
                            if nsub>100_000{break 'messages}
                            let Some((bg,nb))=read_full_pixel_color(server,pos,&init.format)else{incomplete=true;break 'messages};pos+=nb;
                            fill_rgb(&mut canvas,width,height,x,y,w,h,bg);
                            let mut ok=true;
                            for _ in 0..nsub{
                                if pos+bpp+8>server.len(){ok=false;break}
                                let Some((color,nb))=read_full_pixel_color(server,pos,&init.format)else{ok=false;break};pos+=nb;
                                let sx=be16(server,pos) as usize;let sy=be16(server,pos+2) as usize;let sw=be16(server,pos+4) as usize;let sh=be16(server,pos+6) as usize;pos+=8;
                                fill_rgb(&mut canvas,width,height,x+sx,y+sy,sw,sh,color);
                            }
                            if !ok{incomplete=true;break 'messages}
                        }
                        5=>{
                            compressed_rectangles+=1;
                            let Some(npos)=decode_hextile_rect(server,pos,&init.format,&mut canvas,width,height,x,y,w,h)else{incomplete=true;break 'messages};
                            pos=npos;
                        }
                        6=>{
                            compressed_rectangles+=1;
                            if pos+4>server.len(){incomplete=true;break 'messages}
                            let clen=be32(server,pos) as usize;pos+=4;
                            if clen>64*1024*1024||pos+clen>server.len(){incomplete=true;break 'messages}
                            let comp=&server[pos..pos+clen];pos+=clen;
                            let Some(raw)=inflate_continuous(&mut zlibdec,comp,w*h*bpp+16)else{break 'messages};
                            if raw.len()<w*h*bpp||!write_raw_pixels(&mut canvas,width,height,x,y,w,h,&raw,&init.format){incomplete=true;break 'messages}
                        }
                        7=>{
                            compressed_rectangles+=1;
                            let Some(npos)=decode_tight_rect(server,pos,&init.format,&mut canvas,width,height,x,y,w,h,&mut tightdec)else{incomplete=true;break 'messages};
                            pos=npos;
                        }
                        16=>{
                            compressed_rectangles+=1;
                            if pos+4>server.len(){incomplete=true;break 'messages}
                            let clen=be32(server,pos) as usize;pos+=4;
                            if clen>64*1024*1024||pos+clen>server.len(){incomplete=true;break 'messages}
                            let comp=&server[pos..pos+clen];pos+=clen;
                            let tiles=((w+63)/64)*((h+63)/64);
                            let Some(z)=inflate_continuous(&mut zrledec,comp,w*h*4+tiles*96+64)else{break 'messages};
                            if !decode_zrle_rect(&z,&init.format,&mut canvas,width,height,x,y,w,h){incomplete=true;break 'messages}
                        }
                        // Desktop-size / extended-desktop-size pseudo-encodings have no rectangle payload.
                        -223|-308|-305=>{
                            // Resizing is intentionally conservative: retain the current canvas.
                        }
                        other=>{
                            *unsupported.entry(other).or_insert(0)+=1;
                            break 'messages
                        }
                    }
                }
            }
            1=>{
                if pos+5>server.len(){incomplete=true;break}
                let ncolors=be16(server,pos+3) as usize;pos+=5;
                let len=ncolors*6;
                if pos+len>server.len(){incomplete=true;break 'messages}
                pos+=len;
            }
            2=>{}
            3=>{
                if pos+7>server.len(){incomplete=true;break}
                let len=be32(server,pos+3) as usize;pos+=7;
                if len>16*1024*1024||pos+len>server.len(){incomplete=true;break 'messages}
                let text=String::from_utf8_lossy(&server[pos..pos+len]).to_string();
                if !text.is_empty(){cut_texts.push(text)}
                pos+=len;
            }
            _=>{incomplete=true;break}
        }
    }
    (canvas,json!({"updates":updates,"rectangles":rectangles,"raw_rectangles":raw_rectangles,"copy_rectangles":copy_rectangles,"compressed_rectangles":compressed_rectangles,"cut_texts":cut_texts,"unsupported_encodings":unsupported,"incomplete":incomplete,"bytes_consumed":pos}))
}

fn shifted_ascii(c:u8,shift:bool)->Option<char>{
    if !c.is_ascii(){return None}
    if c.is_ascii_alphabetic(){return Some(if shift{(c as char).to_ascii_uppercase()}else{(c as char).to_ascii_lowercase()})}
    if c.is_ascii_digit(){
        if !shift{return Some(c as char)}
        return Some(match c{b'1'=>'!',b'2'=>'@',b'3'=>'#',b'4'=>'$',b'5'=>'%',b'6'=>'^',b'7'=>'&',b'8'=>'*',b'9'=>'(',b'0'=>')',_=>c as char})
    }
    if shift{
        return Some(match c{b'-'=>'_',b'='=>'+',b'['=>'{',b']'=>'}',b'\\'=>'|',b';'=>':',b'\''=>'"',b','=>'<',b'.'=>'>',b'/'=>'?',b'`'=>'~',_=>c as char})
    }
    Some(c as char)
}

fn scan_vnc_keys(client:&[u8])->(Vec<serde_json::Value>,String){
    let mut events=Vec::new();let mut text=String::new();let mut shift=false;
    for i in 0..client.len().saturating_sub(7){
        if client[i]!=4||client[i+1]>1||client[i+2]!=0||client[i+3]!=0{continue}
        let down=client[i+1]!=0;let key=be32(client,i+4);
        let useful=(0x20..=0x7e).contains(&key)||matches!(key,0xff08|0xff09|0xff0d|0xff1b|0xffe1|0xffe2);
        if !useful{continue}
        if key==0xffe1||key==0xffe2{shift=down}
        if down{
            match key{
                0xff08=>{text.pop();}
                0xff0d=>text.push('\n'),
                0xff09=>text.push('\t'),
                0xff1b=>{},
                0x20..=0x7e=>{if let Some(c)=shifted_ascii(key as u8,shift){text.push(c)}}
                _=>{}
            }
        }
        events.push(json!({"offset":i,"down":down,"keysym":format!("0x{key:x}")}));
        if events.len()>=20_000{break}
    }
    (events,text)
}

fn websocket_rfb_payload(data:&[u8])->Option<Vec<u8>>{
    let header_end=data.windows(4).position(|w|w==b"\r\n\r\n")?;
    let header=String::from_utf8_lossy(&data[..header_end]).to_ascii_lowercase();
    if !header.contains("websocket")||!(header.contains("upgrade")||header.contains("sec-websocket")){return None}
    let start=header_end+4;
    let mut pos=start;let mut out=Vec::new();let mut current=Vec::new();let mut fragmented=false;
    while pos+2<=data.len(){
        let b0=data[pos];let b1=data[pos+1];if b0&0x70!=0{break}let fin=b0&0x80!=0;let opcode=b0&0xf;let masked=b1&0x80!=0;
        let mut len=(b1&0x7f) as usize;let mut p=pos+2;
        if len==126{if p+2>data.len(){break}len=be16(data,p) as usize;p+=2}else if len==127{if p+8>data.len(){break}len=usize::try_from(u64::from_be_bytes([data[p],data[p+1],data[p+2],data[p+3],data[p+4],data[p+5],data[p+6],data[p+7]])).ok()?;p+=8}
        let mask=if masked{if p+4>data.len(){break}[data[p],data[p+1],data[p+2],data[p+3]]}else{[0,0,0,0]};if masked{p+=4}
        if len>64*1024*1024||p+len>data.len(){break}
        let mut payload=data[p..p+len].to_vec();if masked{for i in 0..payload.len(){payload[i]^=mask[i%4]}}
        match opcode{
            1|2=>{current=payload;fragmented=!fin;if fin{out.extend_from_slice(&current);current.clear()}}
            0 if fragmented=>{current.extend_from_slice(&payload);if fin{out.extend_from_slice(&current);current.clear();fragmented=false}}
            _=>{}
        }
        pos=p+len;
    }
    if out.is_empty(){None}else{Some(out)}
}


fn scan_vnc_client_clipboard(client:&[u8])->Vec<String>{
    let mut out=Vec::new();
    for i in 0..client.len().saturating_sub(7){
        if client[i]!=6||client[i+1]!=0||client[i+2]!=0||client[i+3]!=0{continue}
        let len=be32(client,i+4) as usize;
        if len==0||len>1024*1024||i+8+len>client.len(){continue}
        let raw=&client[i+8..i+8+len];
        let printable=raw.iter().filter(|c|c.is_ascii_graphic()||matches!(c,b' '|b'\n'|b'\r'|b'\t')).count();
        if printable*10>=raw.len()*8{
            let text=String::from_utf8_lossy(raw).to_string();
            if !out.contains(&text){out.push(text)}
        }
    }
    out
}

fn png_rgb(width:usize,height:usize,pixels:&[u8])->Option<Vec<u8>>{
    if pixels.len()<width*height*3{return None}
    let img=image::RgbImage::from_raw(width as u32,height as u32,pixels[..width*height*3].to_vec())?;
    let mut cur=std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img).write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some(cur.into_inner())
}

pub struct VncAnalyzer;
impl crate::PcapAnalyzer for VncAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"vnc",name:"VNC",group:AnalyzerGroup::Remote,description:"RFB/VNC/noVNC 屏幕 framebuffer Raw/CopyRect/RRE/Hextile/zlib/ZRLE/Tight 重建 PNG 并恢复键盘输入",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut sessions=Vec::new();let mut screens=0usize;let mut total_keys=0usize;
        if let Some(arr)=streams.as_array(){
            for st in arr{
                if st["transport"].as_str()!=Some("tcp"){continue}
                let is_vnc_port=(5900..=5910).any(|p|st["port_a"].as_i64()==Some(p)||st["port_b"].as_i64()==Some(p));
                let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
                let mut dirs=[Vec::new(),Vec::new()];let mut lens=[0usize,0usize];
                for (d,p) in chunks.iter(){
                    let d=*d as usize;if d>=2{continue}
                    // Keep enough for long sessions while bounding memory on hostile captures.
                    let room=64*1024*1024usize-lens[d].min(64*1024*1024);let take=room.min(p.len());
                    dirs[d].extend_from_slice(&p[..take]);lens[d]+=take;
                }
                let ws0=websocket_rfb_payload(&dirs[0]);let ws1=websocket_rfb_payload(&dirs[1]);
                let logical0=ws0.as_ref().unwrap_or(&dirs[0]);let logical1=ws1.as_ref().unwrap_or(&dirs[1]);
                let server_dir={
                    let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
                    // Direction 0 is endpoint_a→endpoint_b. If endpoint_a is the
                    // listening VNC port, server data is direction 0; if endpoint_b is
                    // the listener, server data is direction 1. WebSocket/noVNC
                    // streams are identified by the ServerInit shape instead.
                    if find_server_init(logical0).is_some()&&find_server_init(logical1).is_none(){0}
                    else if find_server_init(logical1).is_some()&&find_server_init(logical0).is_none(){1}
                    else if (5900..=5910).contains(&pa){0}else if (5900..=5910).contains(&pb){1}else if find_server_init(logical0).is_some(){0}else{1}
                };
                let dirs=[logical0,logical1];
                if !is_vnc_port&&ws0.is_none()&&ws1.is_none()&&dirs[server_dir].len()<40{continue}
                let client_dir=1-server_dir;
                let Some(mut init)=find_server_init(&dirs[server_dir])else{continue};
                if let Some(fmt)=scan_client_pixel_format(&dirs[client_dir]){init.format=fmt}
                let (canvas,stats)=parse_vnc_framebuffer(&dirs[server_dir],&init);
                let (keys,typed)=scan_vnc_keys(&dirs[client_dir]);total_keys+=keys.len();
                let mut screen_artifact=None;
                if stats["rectangles"].as_u64().unwrap_or(0)>0{
                    if let Some(png)=png_rgb(init.width,init.height,&canvas){
                        let name=format!("vnc_screen_stream{sid}.png");
                        screen_artifact=db.store_file_artifact(session_id,"vnc_screen",&name,Some("image/png"),&png,json!({"stream_id":sid,"width":init.width,"height":init.height,"server_name":init.name,"pixel_format":json!({"bpp":init.format.bpp,"big_endian":init.format.big_endian,"red_shift":init.format.rshift,"green_shift":init.format.gshift,"blue_shift":init.format.bshift})})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                        if screen_artifact.is_some(){screens+=1}
                    }
                }
                let mut keys_artifact=None;
                if !typed.is_empty(){
                    let name=format!("vnc_keys_stream{sid}.txt");
                    keys_artifact=db.store_file_artifact(session_id,"vnc_keys",&name,Some("text/plain"),typed.as_bytes(),json!({"stream_id":sid,"events":keys.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                }
                let mut clipboard_artifact=None;
                let mut clipboard_parts=stats["cut_texts"].as_array().map(|a|a.iter().filter_map(|x|x.as_str()).map(|s|s.to_string()).collect::<Vec<_>>()).unwrap_or_default();
                clipboard_parts.extend(scan_vnc_client_clipboard(&dirs[client_dir]));
                clipboard_parts.dedup();
                let clipboard=clipboard_parts.join("\n");
                if !clipboard.is_empty(){
                    let name=format!("vnc_clipboard_stream{sid}.txt");
                    clipboard_artifact=db.store_file_artifact(session_id,"vnc_clipboard",&name,Some("text/plain"),clipboard.as_bytes(),json!({"stream_id":sid})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                }
                sessions.push(json!({"stream_id":sid,"endpoint_a":st["endpoint_a"],"port_a":st["port_a"],"endpoint_b":st["endpoint_b"],"port_b":st["port_b"],"server_dir":server_dir,"width":init.width,"height":init.height,"server_name":init.name,"screen_artifact":screen_artifact,"decoded_keys":typed,"keys_artifact":keys_artifact,"clipboard_artifact":clipboard_artifact,"key_events":keys.into_iter().take(500).collect::<Vec<_>>() ,"framebuffer":stats}));
            }
        }
        Ok(result("vnc",json!({"sessions":sessions.len(),"screens":screens,"key_events":total_keys}),json!({"sessions":sessions,"note":"RFB 服务器初始化自动定位；Raw、CopyRect、RRE、Hextile、zlib、ZRLE 与 Tight/JPEG framebuffer 更新重建 PNG，KeyEvent keysym 扫描恢复键盘输入"})))
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    fn init_bytes()->Vec<u8>{
        let mut s=b"RFB 003.008\n".to_vec();s.extend_from_slice(&[1,1]);s.extend_from_slice(&0u32.to_be_bytes());
        s.extend_from_slice(&64u16.to_be_bytes());s.extend_from_slice(&48u16.to_be_bytes());
        s.extend_from_slice(&[32,24,0,1]);s.extend_from_slice(&255u16.to_be_bytes());s.extend_from_slice(&255u16.to_be_bytes());s.extend_from_slice(&255u16.to_be_bytes());s.extend_from_slice(&[16,8,0,0,0,0]);
        s.extend_from_slice(&4u32.to_be_bytes());s.extend_from_slice(b"test");
        s
    }

    #[test]
    fn parses_raw_vnc_framebuffer(){
        let mut s=init_bytes();
        s.push(0);s.push(0);s.extend_from_slice(&1u16.to_be_bytes());
        s.extend_from_slice(&0u16.to_be_bytes());s.extend_from_slice(&0u16.to_be_bytes());s.extend_from_slice(&2u16.to_be_bytes());s.extend_from_slice(&1u16.to_be_bytes());s.extend_from_slice(&0u32.to_be_bytes());
        // little-endian 32-bit truecolor, red and green pixels
        s.extend_from_slice(&0x00ff0000u32.to_le_bytes());s.extend_from_slice(&0x0000ff00u32.to_le_bytes());
        let init=find_server_init(&s).expect("init");
        assert_eq!((init.width,init.height),(64,48));
        let (canvas,stats)=parse_vnc_framebuffer(&s,&init);
        assert_eq!(stats["raw_rectangles"],json!(1));
        assert_eq!(&canvas[..6],&[255,0,0,0,255,0]);
    }

    #[test]
    fn decodes_zrle_solid_and_tight_copy(){
        let mut fmt=parse_pixel_format_bytes(&[32,24,0,1,0,255,0,255,0,255,16,8,0,0,0,0],0).expect("fmt");
        fmt.big_endian=false;
        let mut canvas=vec![0u8;4*4*3];
        // ZRLE solid tile: compressed pixel is little-endian BGR without alpha.
        assert!(decode_zrle_rect(&[1,0,0,255],&fmt,&mut canvas,4,4,0,0,2,2));
        assert_eq!(&canvas[..3],&[255,0,0]);

        // One-pixel Tight copy payload is below the compression threshold and
        // uses RGB byte order directly.
        let payload=[0,255,0,0];
        let mut tight=(0..4).map(|_|flate2::Decompress::new(true)).collect::<Vec<_>>();
        let end=decode_tight_rect(&payload,0,&fmt,&mut canvas,4,4,0,0,1,1,&mut tight).expect("tight");
        assert_eq!(end,payload.len());
        assert_eq!(&canvas[..3],&[255,0,0]);
    }

    #[test]
    fn decodes_hextile_subrect(){
        let fmt=parse_pixel_format_bytes(&[32,24,0,1,0,255,0,255,0,255,16,8,0,0,0,0],0).expect("fmt");
        let mut canvas=vec![0u8;4*4*3];
        // BackgroundSpecified + ForegroundSpecified + AnySubrects, white bg,
        // one black 1x1 subrect at tile coordinate (1,1).
        let mut data=vec![2|4|8];
        data.extend_from_slice(&[255,255,255,0]);data.extend_from_slice(&[0,0,0,0]);
        data.push(1);data.push(0x11);data.push(0x00);
        let end=decode_hextile_rect(&data,0,&fmt,&mut canvas,4,4,0,0,4,4).expect("hextile");
        assert_eq!(end,data.len());
        let i=(1*4+1)*3;assert_eq!(&canvas[i..i+3],&[0,0,0]);
        assert_eq!(&canvas[..3],&[255,255,255]);
    }

    #[test]
    fn detects_client_set_pixel_format(){
        let mut c=b"RFB 003.008\n".to_vec();c.extend_from_slice(&[1,1]);
        c.extend_from_slice(&[0,0,0,0,16,16,0,1]);
        c.extend_from_slice(&31u16.to_be_bytes());c.extend_from_slice(&63u16.to_be_bytes());c.extend_from_slice(&31u16.to_be_bytes());
        c.extend_from_slice(&[11,5,0,0,0,0]);
        let fmt=scan_client_pixel_format(&c).expect("format");
        assert_eq!((fmt.bpp,fmt.rmax,fmt.gmax,fmt.bmax,fmt.rshift),(16,31,63,31,11));
        let red=(31u16<<11).to_le_bytes();
        assert_eq!(rgb_pixel(read_pixel(&red,0,&fmt).unwrap(),&fmt),(255,0,0));
    }

    #[test]
    fn unwraps_masked_novnc_binary_frames(){
        let payload=b"RFB 003.008\n";
        let mask=[1,2,3,4];let masked=payload.iter().enumerate().map(|(i,c)|c^mask[i%4]).collect::<Vec<_>>();
        let mut data=b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n".to_vec();
        data.extend_from_slice(&[0x82,0x80|12]);data.extend_from_slice(&mask);data.extend_from_slice(&masked);
        assert_eq!(websocket_rfb_payload(&data),Some(payload.to_vec()));
    }

    #[test]
    fn scans_vnc_key_events_with_shift(){
        let mut c=Vec::new();
        for (down,key) in [(1,0xffe1u32),(1,u32::from(b'f')),(1,u32::from(b'l')),(1,u32::from(b'a')),(1,u32::from(b'g'))]{c.extend_from_slice(&[4,down,0,0]);c.extend_from_slice(&key.to_be_bytes())}
        let (events,text)=scan_vnc_keys(&c);
        assert_eq!(events.len(),5);
        assert_eq!(text,"FLAG");
    }
}
