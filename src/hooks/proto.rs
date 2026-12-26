//! 钩子输出行协议：`log:<level>:<target>=<message>`
//!
//! 脚本往 stdout 写这个格式的行，qxoidc 按普通日志发出来（tracing）。
//! 不符合格式的行一律丢弃；stderr 整条丢弃（调用方接 Stdio::null）。
//!
//! 设计要点：
//! - 前缀必须是行首字面量 `log:`，前面有空格也不认
//! - level ∈ err|warn|info，大小写不敏感；err 映射 tracing::error
//! - target 由脚本自定义，原样作为 tracing target（不覆盖成 qxoidc），
//!   因此 RUST_LOG=<target>=debug 可以单独过滤
//! - message 中允许出现 ':' 与 '='，只在第一个 ':' 与第一个 '=' 处切分

/// 一行脚本输出解析后的日志指令
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub level: Level,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
}

impl Level {
    /// 解析级别。err|warn|info，大小写不敏感。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "err" | "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

const PREFIX: &str = "log:";

/// 判定这一行是否是协议行（不做完整解析，用于快速跳过）
pub fn is_proto_line(line: &str) -> bool {
    line.starts_with(PREFIX)
}

/// 解析原因：协议行但格式非法
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// 缺 '=' 或 '=' 前缺 ':'，即没有 level/target 段
    MissingDelimiter,
    /// level 段不是 err|warn|info
    InvalidLevel,
    /// target 段为空
    EmptyTarget,
    /// message 段为空（'=' 后没内容）
    EmptyMessage,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingDelimiter => write!(f, "缺少 ':' 或 '=' 分隔符"),
            Self::InvalidLevel => write!(f, "级别非法，应为 err|warn|info"),
            Self::EmptyTarget => write!(f, "target 为空"),
            Self::EmptyMessage => write!(f, "message 为空"),
        }
    }
}

/// 解析一行。返回 Ok(None) 表示这行不是协议行（调用方应丢弃）。
/// 返回 Err 表示是协议行但格式坏了（调用方可打一条 warn 提示脚本作者）。
pub fn parse(line: &str) -> Result<Option<LogLine>, ParseError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if !line.starts_with(PREFIX) {
        return Ok(None);
    }
    let body = &line[PREFIX.len()..];
    // 第一个 ':' 切出 level，剩下的是 target=message
    let (level_s, rest) = body.split_once(':').ok_or(ParseError::MissingDelimiter)?;
    let level = Level::parse(level_s).ok_or(ParseError::InvalidLevel)?;
    // 第一个 '=' 切出 target 与 message（message 里可含 '='）
    let (target, message) = rest.split_once('=').ok_or(ParseError::MissingDelimiter)?;
    let target = target.trim();
    if target.is_empty() {
        return Err(ParseError::EmptyTarget);
    }
    let message = message.trim();
    if message.is_empty() {
        return Err(ParseError::EmptyMessage);
    }
    Ok(Some(LogLine { level, target: target.to_string(), message: message.to_string() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_case_insensitive() {
        assert_eq!(Level::parse("info"), Some(Level::Info));
        assert_eq!(Level::parse("INFO"), Some(Level::Info));
        assert_eq!(Level::parse("Warn"), Some(Level::Warn));
        assert_eq!(Level::parse("ERR"), Some(Level::Error));
        assert_eq!(Level::parse("error"), Some(Level::Error));
    }

    #[test]
    fn illegal_level() {
        assert_eq!(Level::parse("debug"), None);
        assert_eq!(Level::parse(""), None);
        assert_eq!(Level::parse("inform"), None);
    }

    #[test]
    fn non_proto_lines_dropped() {
        assert_eq!(parse("普通输出").unwrap(), None);
        assert_eq!(parse("  log:info:x=y").unwrap(), None); // 前导空格不认
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(parse("xlog:info:x=y").unwrap(), None);
    }

    #[test]
    fn happy_path() {
        let l = parse("log:info:pre_login=开始校验 alice").unwrap().unwrap();
        assert_eq!(l.level, Level::Info);
        assert_eq!(l.target, "pre_login");
        assert_eq!(l.message, "开始校验 alice");
    }

    #[test]
    fn colon_and_eq_in_message() {
        // message 里的 : 和 = 保留原样，只在第一个分隔符处切
        let l = parse("log:warn:my.hook=key=value: ratio=1.5").unwrap().unwrap();
        assert_eq!(l.target, "my.hook");
        assert_eq!(l.message, "key=value: ratio=1.5");
    }

    #[test]
    fn crlf_stripped() {
        let l = parse("log:err:t=boom\r\n").unwrap().unwrap();
        assert_eq!(l.level, Level::Error);
        assert_eq!(l.message, "boom");
    }

    #[test]
    fn malformed() {
        assert_eq!(parse("log:info=noequal"), Err(ParseError::MissingDelimiter));
        assert_eq!(parse("log:debug:t=m"), Err(ParseError::InvalidLevel));
        assert_eq!(parse("log:info:=msg"), Err(ParseError::EmptyTarget));
        assert_eq!(parse("log:info:t="), Err(ParseError::EmptyMessage));
        assert_eq!(parse("log:nope"), Err(ParseError::MissingDelimiter));
    }
}
