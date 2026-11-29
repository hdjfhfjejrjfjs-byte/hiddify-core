//! Standalone helper CLI for `!cgo` (`CGO_ENABLED=0`) environments, direct service management,
//! and Mach-O staticlib compact-unwind neutralization (`strip-macho-unwind`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process;

fn strip_macho_unwind(path: &Path) -> Result<usize, String> {
    let mut buf = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() < 8 || &buf[..8] != b"!<arch>\n" {
        return Ok(0);
    }
    let len = buf.len();
    let mut pos = 8usize;
    let mut patched = 0usize;

    while pos + 60 <= len {
        let size_str = String::from_utf8_lossy(&buf[pos + 48..pos + 58]);
        let Ok(member_size) = size_str.trim().parse::<usize>() else {
            break;
        };
        let data_start = pos + 60;
        let obj_end = data_start.saturating_add(member_size);
        if obj_end > len {
            break;
        }
        let name_field = String::from_utf8_lossy(&buf[pos..pos + 16]);
        let mut obj_start = data_start;
        if let Some(ext_len_str) = name_field.trim().strip_prefix("#1/") {
            if let Ok(ext_len) = ext_len_str.parse::<usize>() {
                obj_start = obj_start.saturating_add(ext_len);
            }
        }
        if obj_start + 32 <= obj_end {
            let magic = u32::from_le_bytes(buf[obj_start..obj_start + 4].try_into().unwrap());
            let filetype =
                u32::from_le_bytes(buf[obj_start + 12..obj_start + 16].try_into().unwrap());
            let ncmds =
                u32::from_le_bytes(buf[obj_start + 16..obj_start + 20].try_into().unwrap());
            // MH_MAGIC_64 (0xfeedfacf) && MH_OBJECT (1): neutralize prebuilt libstd unwind sections
            // in panic=abort archives so Apple ld does not exceed its 3-personality compact-unwind limit
            // when linked alongside libcronet.a.
            if magic == 0xfeed_facf && filetype == 1 {
                let mut cmd_off = obj_start + 32;
                for _ in 0..ncmds {
                    if cmd_off + 8 > obj_end {
                        break;
                    }
                    let cmd = u32::from_le_bytes(buf[cmd_off..cmd_off + 4].try_into().unwrap());
                    let cmdsize =
                        u32::from_le_bytes(buf[cmd_off + 4..cmd_off + 8].try_into().unwrap())
                            as usize;
                    if cmdsize < 8 || cmd_off + cmdsize > obj_end {
                        break;
                    }
                    if cmd == 0x19 && cmd_off + 72 <= obj_end {
                        // LC_SEGMENT_64
                        let nsects = u32::from_le_bytes(
                            buf[cmd_off + 64..cmd_off + 68].try_into().unwrap(),
                        ) as usize;
                        let mut sect_off = cmd_off + 72;
                        for _ in 0..nsects {
                            if sect_off + 80 > cmd_off + cmdsize {
                                break;
                            }
                            let sectname = &buf[sect_off..sect_off + 16];
                            let segname = &buf[sect_off + 16..sect_off + 32];
                            let is_cu = segname.starts_with(b"__LD\0")
                                && sectname.starts_with(b"__compact_unwind");
                            let is_eh = segname.starts_with(b"__TEXT\0")
                                && sectname.starts_with(b"__eh_frame\0");
                            if is_cu || is_eh {
                                let mut new_sect = [0u8; 16];
                                let mut new_seg = [0u8; 16];
                                let s_tag: &[u8] = if is_cu {
                                    b"__debug_ruw"
                                } else {
                                    b"__debug_reh"
                                };
                                new_sect[..s_tag.len()].copy_from_slice(s_tag);
                                new_seg[..7].copy_from_slice(b"__DWARF");
                                buf[sect_off..sect_off + 16].copy_from_slice(&new_sect);
                                buf[sect_off + 16..sect_off + 32].copy_from_slice(&new_seg);
                                // Clear relocations (nreloc = 0) and mark S_ATTR_DEBUG (0x0200_0000)
                                buf[sect_off + 60..sect_off + 64]
                                    .copy_from_slice(&0u32.to_le_bytes());
                                let flags = u32::from_le_bytes(
                                    buf[sect_off + 64..sect_off + 68].try_into().unwrap(),
                                ) | 0x0200_0000;
                                buf[sect_off + 64..sect_off + 68]
                                    .copy_from_slice(&flags.to_le_bytes());
                                patched += 1;
                            }
                            sect_off += 80;
                        }
                    }
                    cmd_off += cmdsize;
                }
            }
        }
        pos = obj_end + (obj_end % 2);
    }

    if patched > 0 {
        fs::write(path, &buf).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(patched)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(code) = hiddify_service_ctl::try_dispatch_cli(&args) {
        process::exit(code);
    }
    if args.len() >= 3 && args[1] == "strip-macho-unwind" {
        for p in &args[2..] {
            if let Err(e) = strip_macho_unwind(Path::new(p)) {
                eprintln!("strip-macho-unwind error: {e}");
                process::exit(1);
            }
        }
        return;
    }
    if args.len() >= 3 && args[1] == "call" {
        let op = &args[2];
        let mut req = Vec::new();
        let _ = io::stdin().read_to_end(&mut req);
        let resp = hiddify_core_rs::dispatch_op(op, &req);
        let _ = io::stdout().write_all(&resp);
        let _ = io::stdout().flush();
        return;
    }
    eprintln!("usage: hiddify-core-rs <call <op> | strip-macho-unwind <lib.a> | admin_bgservice <subcmd> | tunnel <subcmd>>");
    process::exit(2);
}
