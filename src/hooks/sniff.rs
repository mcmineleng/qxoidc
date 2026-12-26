//! Windows 嗅探：MZ 只是强信号，必须验证 PE 头链才判“程序”；否则当脚本按后缀选解释器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecPlan { Program, Script(ScriptKind) }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind { PowerShell, Cmd }
const KNOWN_MACHINE: &[u16] = &[0x014c, 0x8664, 0xaa64, 0x01c0, 0x0200];
pub fn decide(path: &std::path::Path) -> ExecPlan {
    let d = match std::fs::read(path) { Ok(d) if d.len() >= 64 => d, _ => return ExecPlan::Script(script_kind_by_ext(path)) };
    if (d[0], d[1]) != (b'M', b'Z') && (d[0], d[1]) != (b'Z', b'M') { return ExecPlan::Script(script_kind_by_ext(path)); }
    let lf = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
    if lf < 0x40 || lf > 0x1000 || lf % 4 != 0 || lf + 24 > d.len() { return ExecPlan::Script(script_kind_by_ext(path)); }
    if &d[lf..lf + 4] != b"PE\0\0" { return ExecPlan::Script(script_kind_by_ext(path)); }
    let machine = u16::from_le_bytes([d[lf + 4], d[lf + 5]]);
    if !KNOWN_MACHINE.contains(&machine) { return ExecPlan::Script(script_kind_by_ext(path)); }
    let ch = u16::from_le_bytes([d[lf + 22], d[lf + 23]]);
    if ch & 0x0002 == 0 { return ExecPlan::Script(script_kind_by_ext(path)); }
    let n = 1024usize.min(d.len());
    let printable = d.iter().take(n).filter(|b| matches!(b, 0x20..=0x7e | b'\n' | b'\r' | b'\t')).count();
    if printable as f64 / n as f64 > 0.95 { return ExecPlan::Script(script_kind_by_ext(path)); }
    ExecPlan::Program
}
pub fn script_kind_by_ext(path: &std::path::Path) -> ScriptKind {
    match path.extension().and_then(|s| s.to_str()).map(|s| s.to_lowercase()).as_deref() { Some("ps1") => ScriptKind::PowerShell, _ => ScriptKind::Cmd }
}
