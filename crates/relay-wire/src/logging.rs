//! A log field formatter that escapes control characters in values.
//!
//! Clients supply strings that both binaries log (an `app_version`, a tag, a
//! reason). A newline in one would end the record and let the rest read as a
//! record of its own. Every value is logged as a field, so escaping fields
//! covers every call site; the formatter already escapes ANSI sequences.
//! Remote strings are never formatted into the message itself.
use std::fmt;

use tracing::field::{Field, Visit};
use tracing_subscriber::field::{MakeVisitor, VisitFmt, VisitOutput};
use tracing_subscriber::fmt::format::Writer;

/// [`DefaultFields`](tracing_subscriber::fmt::format::DefaultFields)
/// with every value escaped.
#[derive(Clone, Copy, Default)]
pub struct EscapedFields;

impl<'a> MakeVisitor<Writer<'a>> for EscapedFields {
    type Visitor = EscapedVisitor<'a>;

    fn make_visitor(&self, target: Writer<'a>) -> Self::Visitor {
        EscapedVisitor {
            writer: target,
            is_empty: true,
            result: Ok(()),
        }
    }
}

/// Writes `name=value` after a space unless first, as the default visitor does.
pub struct EscapedVisitor<'a> {
    writer: Writer<'a>,
    is_empty: bool,
    result: fmt::Result,
}

impl<'a> EscapedVisitor<'a> {
    fn maybe_pad(&mut self) {
        if self.is_empty {
            self.is_empty = false;
        } else {
            self.result = write!(self.writer, " ");
        }
    }
}

impl<'a> Visit for EscapedVisitor<'a> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.result.is_err() {
            return;
        }
        self.maybe_pad();
        let text = format!("{value:?}");
        self.result = write!(self.writer, "{}={}", field.name(), escape_controls(&text));
    }
}

impl<'a> VisitOutput<fmt::Result> for EscapedVisitor<'a> {
    fn finish(self) -> fmt::Result {
        self.result
    }
}

impl<'a> VisitFmt for EscapedVisitor<'a> {
    fn writer(&mut self) -> &mut dyn fmt::Write {
        &mut self.writer
    }
}

/// `s` with every control character written as text: `\n`, `\r`, and
/// `u{..}` for the rest of C0 and DEL. Tab is left as is.
pub fn escape_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c < ' ' && c != '\t') || c == '\u{7f}' => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// The output every event is written to, locked per write.
    struct Locked<'a>(&'a std::sync::Mutex<Vec<u8>>);

    impl io::Write for Locked<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Locked<'a>;
        fn make_writer(&'a self) -> Locked<'a> {
            Locked(&self.0)
        }
    }

    #[test]
    fn a_forged_newline_stays_inside_its_field() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sub = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(Sink(buf.clone()))
            .fmt_fields(EscapedFields)
            .finish();
        let guard = tracing::subscriber::set_default(sub);
        tracing::info!(
            app_version = "1.0\nINFO vrc-we-server: forged",
            tag = ?"\u{1b}[31mred\u{1b}[0m\r".to_string(),
            "client hello"
        );
        tracing::info!(count = 3, "registered");
        drop(guard);
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "two events, two lines: {text:?}");
        assert!(
            lines[0].contains(r#"app_version="1.0\nINFO vrc-we-server: forged""#),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("\\r"), "{}", lines[0]);
        assert!(lines[1].contains("count=3"), "{}", lines[1]);
    }
}
