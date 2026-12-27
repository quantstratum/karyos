// SPDX-License-Identifier: Apache-2.0

//! Checks of the generated `include/karyos.h` against the Rust source.
//! `make header-check` (`scripts/check-header.sh`) proves the committed
//! header is byte for byte what cbindgen 0.29.4 generates from this crate
//! and `cbindgen.toml` (karyos#697, F8 of quantstratum-docs:
//! karyos/design/ffi-gap-analysis.md). These tests need no cbindgen and
//! run with `cargo test`: the same exported functions with the same C
//! types, every status code, the ABI version, and every constant of
//! `c_header.rs` against the value it names (a status, an enum, a limit).
//!
//! They read both files as text and cover the constructs the ABI uses: one
//! `#define NAME VALUE` per constant, `typedef struct` declarations with one
//! field per statement, `typedef void (*name)(...)` callback types matched
//! with the `pub type Name = Option<unsafe extern "C" fn(...)>` aliases of
//! `abi.rs`, prototypes whose function pointer parameters use such a
//! typedef, and the `extern "C" fn` items and `pub struct` items of
//! `abi.rs` whose types the tables in [`c_type`] and [`c_struct`] know.
//! A `struct` keyword before a type name (cbindgen writes
//! `const struct karyos_detail *`) is dropped. Anything else fails the
//! test.

use std::collections::BTreeMap;

use crate::abi::{ABI_VERSION_MAJOR, ABI_VERSION_MINOR, ABI_VERSION_PATCH};
use crate::status::Status;

const HEADER: &str = include_str!("../include/karyos.h");
const ABI: &str = include_str!("abi.rs");

/// A function's C return type and parameter types.
type Signature = (String, Vec<String>);

/// A struct's fields: names and C types, in order.
type Fields = Vec<(String, String)>;

/// The C name of a struct of `abi.rs`.
fn c_struct(rust: &str) -> &'static str {
    match rust {
        "ClientOptions" => "karyos_client_options",
        "Detail" => "karyos_detail",
        "Accepted" => "karyos_accepted",
        "ReadinessOut" => "karyos_readiness",
        "DriverOptions" => "karyos_driver_options",
        "StreamOptions" => "karyos_stream_options",
        "MessageInfo" => "karyos_message_info",
        "ImageChange" => "karyos_image_change",
        "PollReport" => "karyos_poll_report",
        "Outcome" => "karyos_outcome",
        "SubscriptionOptions" => "karyos_subscription_options",
        "OfferOptions" => "karyos_offer_options",
        "ArchiveOptions" => "karyos_archive_options",
        "Recording" => "karyos_recording",
        "SubscriptionRejoin" => "karyos_subscription_rejoin",
        "ReplayOptions" => "karyos_replay_options",
        "ReplaySubscriptionOptions" => "karyos_replay_subscription_options",
        "SubscriptionEnd" => "karyos_subscription_end",
        "ClusterClientOptions" => "karyos_cluster_client_options",
        "ClusterBounds" => "karyos_cluster_bounds",
        "ClusterStamp" => "karyos_cluster_stamp",
        "ClusterSend" => "karyos_cluster_send",
        "ClusterEvent" => "karyos_cluster_event",
        other => panic!("no C struct for the Rust struct `{other}`; extend the table"),
    }
}

/// The C type of a Rust type the boundary uses.
fn c_type(rust: &str) -> String {
    let c = match rust.trim() {
        "i32" => "int32_t",
        "u32" => "uint32_t",
        "u64" => "uint64_t",
        "usize" => "size_t",
        "*mut u32" => "uint32_t *",
        "*mut u64" => "uint64_t *",
        "*const u8" => "const uint8_t *",
        "*mut u8" => "uint8_t *",
        "*const u64" => "const uint64_t *",
        "*const c_char" => "const char *",
        "*const ClientOptions" => "const karyos_client_options *",
        "*mut ClientOptions" => "karyos_client_options *",
        "*mut Detail" => "karyos_detail *",
        "*mut Accepted" => "karyos_accepted *",
        "*mut ReadinessOut" => "karyos_readiness *",
        "*mut *mut u8" => "uint8_t **",
        "*const DriverOptions" => "const karyos_driver_options *",
        "*mut DriverOptions" => "karyos_driver_options *",
        "*const StreamOptions" => "const karyos_stream_options *",
        "*mut StreamOptions" => "karyos_stream_options *",
        "i64" => "int64_t",
        "*mut c_void" => "void *",
        "*const MessageInfo" => "const karyos_message_info *",
        "*mut ImageChange" => "karyos_image_change *",
        "*mut PollReport" => "karyos_poll_report *",
        "*const SubscriptionOptions" => "const karyos_subscription_options *",
        "*const OfferOptions" => "const karyos_offer_options *",
        "*mut OfferOptions" => "karyos_offer_options *",
        "*mut SubscriptionOptions" => "karyos_subscription_options *",
        "MessageHandler" => "karyos_message_handler",
        "ConflatedHandler" => "karyos_conflated_handler",
        "*const Outcome" => "const karyos_outcome *",
        "OutcomeHandler" => "karyos_outcome_handler",
        "*const ArchiveOptions" => "const karyos_archive_options *",
        "*const Recording" => "const karyos_recording *",
        "RecordingHandler" => "karyos_recording_handler",
        "*mut SubscriptionRejoin" => "karyos_subscription_rejoin *",
        "*const ReplayOptions" => "const karyos_replay_options *",
        "*mut ReplayOptions" => "karyos_replay_options *",
        "*mut i32" => "int32_t *",
        "*const ReplaySubscriptionOptions" => "const karyos_replay_subscription_options *",
        "*mut ReplaySubscriptionOptions" => "karyos_replay_subscription_options *",
        "*mut SubscriptionEnd" => "karyos_subscription_end *",
        "*const ClusterClientOptions" => "const karyos_cluster_client_options *",
        "*mut ClusterClientOptions" => "karyos_cluster_client_options *",
        "*const ClusterBounds" => "const karyos_cluster_bounds *",
        "*mut ClusterBounds" => "karyos_cluster_bounds *",
        "*const ClusterStamp" => "const karyos_cluster_stamp *",
        "*mut ClusterStamp" => "karyos_cluster_stamp *",
        "*mut ClusterSend" => "karyos_cluster_send *",
        "*const ClusterEvent" => "const karyos_cluster_event *",
        "ClusterEventHandler" => "karyos_cluster_event_handler",
        other => panic!("no C type for the Rust type `{other}`; extend the table"),
    };
    c.to_owned()
}

/// A C type with one space before each `*` and single spaces elsewhere,
/// without the `struct` keyword.
fn normalize(c: &str) -> String {
    c.replace('*', " * ")
        .split_whitespace()
        .filter(|word| *word != "struct")
        .collect::<Vec<_>>()
        .join(" ")
}

/// The lines (from 1) of `text` where a comment opener `/*` sits inside a
/// comment: C does not nest comments, so the comment ends at the first
/// `*/`, and compilers warn (`-Wcomment`).
fn nested_comment_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut offset = 0;
    while let Some(start) = text[offset..].find("/*") {
        let body = offset + start + 2;
        let end = text[body..].find("*/").map_or(text.len(), |end| body + end);
        let mut inner = body;
        while let Some(found) = text[inner..end].find("/*") {
            let at = inner + found;
            lines.push(text[..at].matches('\n').count() + 1);
            inner = at + 2;
        }
        offset = (end + 2).min(text.len());
    }
    lines
}

/// The header without comments.
fn header_code() -> String {
    let mut code = String::new();
    let mut rest = HEADER;
    while let Some(start) = rest.find("/*") {
        code.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("an unterminated comment");
        rest = &rest[start + end + 2..];
    }
    code.push_str(rest);
    code
}

/// The header's `#define`s of `KARYOS_` names.
fn header_defines() -> BTreeMap<String, i64> {
    header_code()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("#define "))
        .filter_map(|define| {
            let mut parts = define.split_whitespace();
            let name = parts.next()?;
            let value = parts.next()?;
            assert!(parts.next().is_none(), "`{define}` is not NAME VALUE");
            // `UINT64_MAX` is no `i64`: its defines are checked by name
            // (`the_header_states_the_conflation_constants`).
            (value != "UINT64_MAX").then_some(())?;
            name.starts_with("KARYOS_").then(|| {
                let value = value.parse().unwrap_or_else(|_| panic!("`{define}`"));
                (name.to_owned(), value)
            })
        })
        .collect()
}

/// The header's code without comments and without its struct
/// declarations, and the structs it declares.
fn header_structs() -> (String, BTreeMap<String, Fields>) {
    let mut code = header_code();
    let mut structs = BTreeMap::new();
    while let Some(start) = code.find("typedef struct ") {
        let open = start + code[start..].find('{').expect("a struct body");
        let close = open + code[open..].find('}').expect("a struct body");
        let end = close + code[close..].find(';').expect("a typedef name");
        let name = code[close + 1..end].trim().to_owned();
        assert_eq!(
            code[start + "typedef struct ".len()..open].trim(),
            name,
            "the struct tag and the typedef name differ"
        );
        let fields = code[open + 1..close]
            .split(';')
            .map(str::trim)
            .filter(|field| !field.is_empty())
            .map(|field| {
                // An array field, `TYPE NAME[N]`: its name carries the
                // length, as `rust_structs` writes a `[u8; N]`.
                if let Some((head, length)) =
                    field.strip_suffix(']').and_then(|f| f.rsplit_once('['))
                {
                    let (c, name) = split_name(head);
                    return (format!("{name}[{}]", length.trim()), c);
                }
                let (c, name) = split_name(field);
                (name, c)
            })
            .collect();
        structs.insert(name, fields);
        code.replace_range(start..=end, "");
    }
    (code, structs)
}

/// The `pub struct` items of `abi.rs`, with their C names and types.
fn rust_structs() -> BTreeMap<String, Fields> {
    let mut structs = BTreeMap::new();
    let mut rest = ABI;
    while let Some(at) = rest.find("\npub struct ") {
        rest = &rest[at + "\npub struct ".len()..];
        let open = rest.find('{').expect("a struct body");
        let close = rest.find("\n}").expect("a struct body");
        let name = c_struct(rest[..open].trim()).to_owned();
        let fields = rest[open + 1..close]
            .lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("pub "))
            .map(|field| {
                let (name, rust) = field
                    .trim_end_matches(',')
                    .split_once(':')
                    .expect("name: type");
                // A byte array, `[u8; N]`: C's `uint8_t NAME[N]`.
                if let Some(length) = rust
                    .trim()
                    .strip_prefix("[u8;")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    return (
                        format!("{}[{}]", name.trim(), length.trim()),
                        "uint8_t".to_owned(),
                    );
                }
                (name.trim().to_owned(), normalize(&c_type(rust)))
            })
            .collect();
        structs.insert(name, fields);
    }
    structs
}

/// The prefix of a callback type's typedef.
const HANDLER_TYPEDEF: &str = "typedef void (*";

/// The header's code without comments, structs and callback typedefs, and
/// the callback types it declares: each name with its parameter types.
fn header_handlers() -> (String, BTreeMap<String, Vec<String>>) {
    let mut code = header_structs().0;
    let mut handlers = BTreeMap::new();
    while let Some(start) = code.find(HANDLER_TYPEDEF) {
        let end = start + code[start..].find(';').expect("a typedef's end");
        let typedef = code[start + HANDLER_TYPEDEF.len()..end].to_owned();
        let (name, rest) = typedef.split_once(')').expect("the typedef's name");
        let parameters = rest
            .trim()
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("the typedef's parameters")
            .split(',')
            .map(|parameter| split_name(parameter).0)
            .collect();
        handlers.insert(name.trim().to_owned(), parameters);
        code.replace_range(start..=end, "");
    }
    (code, handlers)
}

/// The `pub type` callback aliases of `abi.rs`: each C name with its
/// parameter types.
fn rust_handlers() -> BTreeMap<String, Vec<String>> {
    let mut handlers = BTreeMap::new();
    let mut rest = ABI;
    while let Some(at) = rest.find("\npub type ") {
        rest = &rest[at + "\npub type ".len()..];
        let end = rest.find(';').expect("an alias's end");
        // One line, without rustfmt's line breaks and trailing comma.
        let alias = rest[..end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("< ", "<")
            .replace("( ", "(")
            .replace(", )", ")")
            .replace("), >", ")>");
        let (name, target) = alias.split_once('=').expect("name = type");
        let parameters = target
            .trim()
            .strip_prefix("Option<unsafe extern \"C\" fn(")
            .and_then(|target| target.strip_suffix(")>"))
            .expect("a callback alias: Option<unsafe extern \"C\" fn(...)>")
            .split(',')
            // A parameter's name, which cbindgen writes into the typedef,
            // is not part of its type.
            .map(|parameter| {
                parameter
                    .split_once(':')
                    .map_or(parameter, |(_, rust)| rust)
            })
            .map(|parameter| normalize(&c_type(parameter)))
            .collect();
        handlers.insert(c_type(name), parameters);
    }
    handlers
}

/// The header's prototypes.
fn header_functions() -> BTreeMap<String, Signature> {
    let code: String = header_handlers()
        .0
        .lines()
        // cbindgen ends its C++ guard with `}  // extern "C"`.
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code).trim())
        .filter(|line| {
            !line.starts_with('#') && *line != "extern \"C\" {" && !line.starts_with('}')
        })
        .collect::<Vec<_>>()
        .join(" ");
    code.split(';')
        .map(str::trim)
        .filter(|statement| !statement.is_empty())
        .map(|statement| {
            // A `static inline` init's definition, `static inline int32_t
            // karyos_X_init(karyos_X *options) { return ...`: its prototype
            // is the part before the body, which declares the exported
            // symbol of that name an older header's binary calls.
            match statement.strip_prefix("static inline ") {
                Some(inline) => inline.split_once('{').expect("a body").0.trim(),
                None => statement,
            }
        })
        .map(|prototype| {
            let open = prototype.find('(').expect("a prototype");
            let close = prototype.rfind(')').expect("a prototype");
            let (head, name) = split_name(&prototype[..open]);
            let parameters = prototype[open + 1..close]
                .split(',')
                .map(|parameter| split_name(parameter).0)
                .collect();
            (name, (head, parameters))
        })
        .collect()
}

/// A declaration split into its normalized type and its trailing name.
fn split_name(declaration: &str) -> (String, String) {
    let declaration = declaration.trim();
    let at = declaration
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |at| at + 1);
    (normalize(&declaration[..at]), declaration[at..].to_owned())
}

/// The `extern "C" fn` items of `abi.rs`, with their C types.
fn rust_functions() -> BTreeMap<String, Signature> {
    let mut functions = BTreeMap::new();
    let mut rest = ABI;
    while let Some(at) = rest.find("extern \"C\" fn ") {
        rest = &rest[at + "extern \"C\" fn ".len()..];
        let open = rest.find('(').expect("a parameter list");
        let close = rest.find(')').expect("a parameter list");
        let name = rest[..open].trim().to_owned();
        let parameters = rest[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|parameter| !parameter.is_empty())
            .map(|parameter| {
                let (_, rust) = parameter.split_once(':').expect("name: type");
                normalize(&c_type(rust))
            })
            .collect();
        let body = rest[close..].find('{').expect("a body");
        let returns = rest[close + 1..close + body]
            .trim()
            .strip_prefix("->")
            .map_or_else(|| "void".to_owned(), |rust| normalize(&c_type(rust)));
        functions.insert(name, (returns, parameters));
    }
    functions
}

#[test]
fn the_header_declares_every_exported_function_with_its_types() {
    let rust = rust_functions();
    assert!(rust.contains_key("karyos_abi_version"));
    assert_eq!(header_functions(), rust);
}

/// The test kit's fault hook stays apart from the C ABI: `karyos.h` names
/// no `karyos_test_` symbol and `abi.rs` exports none, and the hook's own header
/// declares exactly the one function `abi/test_hooks.rs` exports, with its
/// types.
#[test]
fn the_fault_hook_is_declared_apart_from_karyos_h() {
    const HOOKS_HEADER: &str = include_str!("../include/karyos_test_hooks.h");
    const HOOKS: &str = include_str!("abi/test_hooks.rs");
    assert!(!HEADER.contains("karyos_test_"));
    assert!(!ABI.contains("fn karyos_test_"));
    // The fault hook and the harness cluster's seven calls (karyos#698).
    const DECLARED: [&str; 8] = [
        "int32_t karyos_test_panic_next_duty_cycle(uint64_t driver);",
        "int32_t karyos_test_cluster_open(const karyos_cluster_bounds *bounds, const uint8_t *primary, const uint8_t *standby, uint64_t *cluster);",
        "int32_t karyos_test_cluster_close(uint64_t cluster);",
        "int32_t karyos_test_cluster_register(uint64_t cluster, uint64_t client_id, uint64_t *epoch, karyos_cluster_bounds *bounds, karyos_cluster_stamp *from);",
        "int32_t karyos_test_cluster_deliver(uint64_t cluster, const karyos_cluster_send *send, const uint8_t *command, size_t length, karyos_cluster_stamp *from, uint32_t *reply, uint64_t *value, uint8_t *buffer, size_t capacity, size_t *written);",
        "int32_t karyos_test_cluster_leader(uint64_t cluster, uint32_t *has_leader, uint64_t *leader, karyos_cluster_stamp *from);",
        "int32_t karyos_test_cluster_stop(uint64_t cluster, uint64_t server, uint32_t *has_leader, uint64_t *leader, karyos_cluster_stamp *from);",
        "int32_t karyos_test_cluster_promote(uint64_t cluster, uint32_t *has_leader, uint64_t *leader, karyos_cluster_stamp *from);",
    ];
    assert_eq!(HOOKS.matches("extern \"C\" fn ").count(), DECLARED.len());
    assert!(
        HOOKS.contains(
            "pub extern \"C\" fn karyos_test_panic_next_duty_cycle(driver: u64) -> i32 {"
        )
    );
    let flat = HOOKS_HEADER
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for declaration in DECLARED {
        assert!(flat.contains(declaration), "{declaration}");
        let name = declaration
            .split_once('(')
            .and_then(|(head, _)| head.rsplit_once(' '))
            .map(|(_, name)| name)
            .unwrap();
        assert!(
            HOOKS.contains(&format!("extern \"C\" fn {name}(")),
            "{name} is not exported"
        );
    }
    assert_eq!(HOOKS_HEADER.matches("karyos_test_").count(), DECLARED.len());
}

#[test]
fn the_header_declares_every_callback_type_with_its_parameters() {
    let rust = rust_handlers();
    assert!(rust.contains_key("karyos_message_handler"));
    assert_eq!(header_handlers().1, rust);
}

#[test]
fn the_header_declares_every_struct_with_its_fields() {
    let rust = rust_structs();
    assert!(rust.contains_key("karyos_detail"));
    assert_eq!(header_structs().1, rust);
}

/// Every `_init` is the header's `static inline` wrapper over an exported
/// `_init_sized` with the caller's `sizeof` (owner item 48's option A,
/// interim), so a struct that grows is never filled past a caller's.
#[test]
fn every_init_is_an_inline_over_a_sized_export() {
    let functions = rust_functions();
    let inits: Vec<String> = header_functions()
        .into_keys()
        .filter(|name| name.ends_with("_init"))
        .collect();
    assert_eq!(inits.len(), 10, "{inits:?}");
    let flat = HEADER.split_whitespace().collect::<Vec<_>>().join(" ");
    for name in inits {
        assert!(
            flat.contains(&format!("static inline int32_t {name}(")),
            "{name} is not the header's inline wrapper"
        );
        assert!(
            flat.contains(&format!("return {name}_sized( options, sizeof *options);"))
                || flat.contains(&format!("return {name}_sized(options, sizeof *options);")),
            "{name} does not pass its sizeof"
        );
        assert!(
            functions.contains_key(&format!("{name}_sized")),
            "{name}_sized is not exported"
        );
    }
}

#[test]
fn the_header_states_every_status_code() {
    let defines = header_defines();
    let statuses: BTreeMap<String, i64> = Status::ALL
        .iter()
        .map(|status| (status.name().to_owned(), i64::from(status.code())))
        .collect();
    let in_header: BTreeMap<String, i64> = defines
        .iter()
        .filter(|(name, _)| name.as_str() == "KARYOS_OK" || name.starts_with("KARYOS_E_"))
        .map(|(name, value)| (name.clone(), *value))
        .collect();
    assert_eq!(in_header, statuses);
}

#[test]
fn the_header_states_the_abi_version() {
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_ABI_VERSION_MAJOR"],
        i64::from(ABI_VERSION_MAJOR)
    );
    assert_eq!(
        defines["KARYOS_ABI_VERSION_MINOR"],
        i64::from(ABI_VERSION_MINOR)
    );
    assert_eq!(
        defines["KARYOS_ABI_VERSION_PATCH"],
        i64::from(ABI_VERSION_PATCH)
    );
    assert_eq!(defines["KARYOS_NULL_HANDLE"], 0);
    let version =
        format!("ABI version {ABI_VERSION_MAJOR}.{ABI_VERSION_MINOR}.{ABI_VERSION_PATCH}");
    assert!(
        HEADER.contains(&version),
        "the header's comment names {version}"
    );
}

#[test]
fn no_comment_of_the_header_opens_another() {
    assert_eq!(nested_comment_lines(HEADER), Vec::<usize>::new());
    // The check finds one: a stray opener left in a doc comment, as merge
    // fc3be2c2 left in karyos_publication_claim's.
    assert_eq!(
        nested_comment_lines("int a;\n/**\n * text and a/**\n * text\n */\nint b;"),
        [3]
    );
    assert_eq!(
        nested_comment_lines("/* one */ /* two */"),
        Vec::<usize>::new()
    );
}

#[test]
fn the_parsers_read_what_they_are_given() {
    assert_eq!(normalize("const  char*"), "const char *");
    assert_eq!(normalize("uint32_t *"), "uint32_t *");
    assert_eq!(
        split_name(" uint32_t *major"),
        ("uint32_t *".to_owned(), "major".to_owned())
    );
}

/// `karyos_driver_options.network`'s values are the library's (karyos#735).
#[test]
fn the_header_states_the_network_constants() {
    use crate::api::driver;
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_NETWORK_OFF"],
        i64::from(driver::NETWORK_OFF)
    );
    assert_eq!(defines["KARYOS_NETWORK_ON"], i64::from(driver::NETWORK_ON));
}

/// The readiness codes are the admission protocol's probe codes, so a
/// host and a probe read the same values (R-CORE-35).
#[test]
fn the_header_states_the_readiness_constants() {
    use karyos_protocol::admission::probe;
    let defines = header_defines();
    let codes = [
        ("KARYOS_READINESS_STARTING", probe::STARTING),
        ("KARYOS_READINESS_READY", probe::READY),
        ("KARYOS_READINESS_RECOVERING", probe::RECOVERING),
        ("KARYOS_READINESS_NOT_READY", probe::NOT_READY),
        ("KARYOS_READINESS_FAILED", probe::FAILED),
        ("KARYOS_READINESS_REASON_NONE", probe::NONE),
        (
            "KARYOS_READINESS_REASON_NOT_ADMITTING",
            probe::NOT_ADMITTING,
        ),
        ("KARYOS_READINESS_REASON_FULL", probe::FULL),
        ("KARYOS_READINESS_REASON_TERMINAL", probe::TERMINAL),
        (
            "KARYOS_READINESS_REASON_STARTUP_DEADLINE",
            probe::STARTUP_DEADLINE,
        ),
    ];
    for (name, code) in codes {
        assert_eq!(defines[name], i64::try_from(code).unwrap(), "{name}");
    }
}

#[test]
fn the_header_states_the_client_constants() {
    use crate::api::client;
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_CLIENTS"],
        i64::from(client::MAX_CLIENTS)
    );
    assert_eq!(
        defines["KARYOS_IDLE_BUSY_SPIN"],
        i64::from(client::IDLE_BUSY_SPIN)
    );
    assert_eq!(defines["KARYOS_IDLE_YIELD"], i64::from(client::IDLE_YIELD));
    assert_eq!(defines["KARYOS_IDLE_SLEEP"], i64::from(client::IDLE_SLEEP));
    assert_eq!(
        defines["KARYOS_IDLE_YIELD_THEN_SLEEP"],
        i64::from(client::IDLE_YIELD_THEN_SLEEP)
    );
}

#[test]
fn the_header_states_the_publication_constants() {
    use crate::api::publication;
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_PUBLICATIONS"],
        i64::from(publication::MAX_PUBLICATIONS)
    );
    assert_eq!(
        defines["KARYOS_MAX_CLAIMS"],
        i64::from(publication::MAX_CLAIMS)
    );
}

#[test]
fn the_header_states_the_driver_constants() {
    use crate::api::driver;
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_DRIVERS"],
        i64::from(driver::MAX_DRIVERS)
    );
    assert_eq!(
        defines["KARYOS_PROTOCOL_VERSION"],
        i64::try_from(driver::PROTOCOL_VERSION).unwrap()
    );
    assert_eq!(
        defines["KARYOS_PUBLICATION_EXCLUSIVE"],
        i64::from(driver::PUBLICATION_EXCLUSIVE)
    );
    assert_eq!(
        defines["KARYOS_PUBLICATION_CONCURRENT"],
        i64::from(driver::PUBLICATION_CONCURRENT)
    );
    assert_eq!(defines["KARYOS_LOSS_HOLD"], i64::from(driver::LOSS_HOLD));
    assert_eq!(
        defines["KARYOS_LOSS_CONTINUE"],
        i64::from(driver::LOSS_CONTINUE)
    );
    assert_eq!(defines["KARYOS_LOSS_ABORT"], i64::from(driver::LOSS_ABORT));
}

/// The clock domains match the client's codes (`ClockDomain::code`).
#[test]
fn the_header_states_the_clock_domains() {
    use karyos_client::schedule::ClockDomain;

    use crate::abi::{CLOCK_MONOTONIC, CLOCK_TAI};
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_CLOCK_MONOTONIC"],
        i64::from(CLOCK_MONOTONIC)
    );
    assert_eq!(defines["KARYOS_CLOCK_TAI"], i64::from(CLOCK_TAI));
    assert_eq!(u64::from(CLOCK_MONOTONIC), ClockDomain::Monotonic.code());
    assert_eq!(u64::from(CLOCK_TAI), ClockDomain::Tai.code());
}

#[test]
fn the_header_states_the_subscription_constants() {
    use crate::abi::{MESSAGE_END_OF_STREAM, MESSAGE_TRACED};
    use crate::api::subscription;
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_SUBSCRIPTIONS"],
        i64::from(subscription::MAX_SUBSCRIPTIONS)
    );
    assert_eq!(
        defines["KARYOS_MESSAGE_END_OF_STREAM"],
        i64::from(MESSAGE_END_OF_STREAM)
    );
    assert_eq!(defines["KARYOS_MESSAGE_TRACED"], i64::from(MESSAGE_TRACED));
}

#[test]
fn the_header_states_the_conflation_constants() {
    use crate::api::conflated;
    assert_eq!(
        header_defines()["KARYOS_MAX_CONFLATED_SUBSCRIPTIONS"],
        i64::from(conflated::MAX_CONFLATED_SUBSCRIPTIONS)
    );
    assert_eq!(conflated::FRESH, u64::MAX);
    assert!(
        header_code()
            .lines()
            .any(|line| line.trim() == "#define KARYOS_FRESH UINT64_MAX")
    );
}

#[test]
fn the_header_states_the_archive_constants() {
    use crate::abi::{RECORDING_RECORDING, RECORDING_STOPPED};
    use karyos_archive::catalog::{FailKind, StopReason};
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_ARCHIVES"],
        i64::from(crate::api::archive::MAX_ARCHIVES)
    );
    assert_eq!(
        defines["KARYOS_RECORDING_RECORDING"],
        i64::from(RECORDING_RECORDING)
    );
    assert_eq!(
        defines["KARYOS_RECORDING_STOPPED"],
        i64::from(RECORDING_STOPPED)
    );
    for (name, reason) in [
        ("KARYOS_STOP_NORMAL", StopReason::Normal),
        ("KARYOS_STOP_RECOVERED", StopReason::Recovered),
        ("KARYOS_STOP_EMPTY", StopReason::Empty),
        ("KARYOS_STOP_LAPPED", StopReason::Lapped),
        ("KARYOS_STOP_STOPPED", StopReason::Stopped),
        ("KARYOS_STOP_SHUTDOWN", StopReason::Shutdown),
        (
            "KARYOS_STOP_SOURCE_FAILED",
            StopReason::Failed(FailKind::Source),
        ),
        (
            "KARYOS_STOP_REQUIRED_LAPPED",
            StopReason::Failed(FailKind::RequiredLapped),
        ),
        (
            "KARYOS_STOP_INVALID_SOURCE",
            StopReason::Failed(FailKind::Invalid),
        ),
    ] {
        assert_eq!(
            Some(defines[name]),
            crate::abi::stop_reason(reason).map(i64::from),
            "{name}"
        );
    }
}

/// The replay rates and the subscription end codes (F9c): the header's
/// defines are the library's, and the rates are the control wire's.
#[test]
fn the_header_states_the_replay_rates_and_end_codes() {
    use crate::abi::{
        END_CLOSED_BY_OVERRUN, END_END_OF_STREAM, END_IMAGE_RETIRED, END_NONE, END_OTHER,
        END_REVOKED, END_STREAM_REMOVED, REPLAY_AS_RECORDED, REPLAY_FULL, REPLAY_SCALED,
    };
    let defines = header_defines();
    for (name, value) in [
        ("KARYOS_REPLAY_FULL", REPLAY_FULL),
        ("KARYOS_REPLAY_AS_RECORDED", REPLAY_AS_RECORDED),
        ("KARYOS_REPLAY_SCALED", REPLAY_SCALED),
        ("KARYOS_END_NONE", END_NONE),
        ("KARYOS_END_END_OF_STREAM", END_END_OF_STREAM),
        ("KARYOS_END_IMAGE_RETIRED", END_IMAGE_RETIRED),
        ("KARYOS_END_STREAM_REMOVED", END_STREAM_REMOVED),
        ("KARYOS_END_REVOKED", END_REVOKED),
        ("KARYOS_END_CLOSED_BY_OVERRUN", END_CLOSED_BY_OVERRUN),
        ("KARYOS_END_OTHER", END_OTHER),
        (
            "KARYOS_IMAGE_CHANGE_SIZE_ENDS",
            crate::abi::IMAGE_CHANGE_SIZE_ENDS,
        ),
        (
            "KARYOS_IMAGE_CHANGE_SIZE_JOIN_LOSS",
            crate::abi::IMAGE_CHANGE_SIZE_JOIN_LOSS,
        ),
    ] {
        assert_eq!(defines[name], i64::from(value), "{name}");
    }
}

#[test]
fn the_header_states_the_rejoin_and_merge_codes() {
    use crate::abi::{MERGE_NONE, MERGE_OTHER, REJOIN_ARCHIVE, merge_code};
    use karyos_client::MergeError;
    let defines = header_defines();
    assert_eq!(defines["KARYOS_REJOIN_ARCHIVE"], i64::from(REJOIN_ARCHIVE));
    assert_eq!(defines["KARYOS_MERGE_NONE"], i64::from(MERGE_NONE));
    assert_eq!(defines["KARYOS_MERGE_OTHER"], i64::from(MERGE_OTHER));
    let overrun = || karyos_client::Overrun::new(0, 1, 1);
    let error = || karyos_client::ClientError::Timeout;
    for (name, failure) in [
        (
            "KARYOS_MERGE_REPLAY_OVERRUN",
            MergeError::ReplayOverrun(overrun()),
        ),
        ("KARYOS_MERGE_REPLAY", MergeError::Replay(error())),
        (
            "KARYOS_MERGE_LIVE_OVERRUN",
            MergeError::LiveOverrun(overrun()),
        ),
        ("KARYOS_MERGE_LIVE", MergeError::Live(error())),
    ] {
        assert_eq!(defines[name], i64::from(merge_code(&failure)), "{name}");
    }
    for (name, code) in [
        ("KARYOS_MERGE_EPOCH_CHANGED", 1),
        ("KARYOS_MERGE_REPLAY_SHORT", 2),
        ("KARYOS_MERGE_MISMATCH", 3),
        ("KARYOS_MERGE_LANE", 4),
        ("KARYOS_MERGE_REPLAY_REVOKED", 6),
    ] {
        assert_eq!(defines[name], code, "{name}");
    }
}

/// karyos#1455: the kinds of a poll's report and their details are the
/// library's, and the struct's first size is its size.
#[test]
fn the_header_states_the_poll_report_constants() {
    use crate::abi::{
        OVERRUN_CLOSED, OVERRUN_OTHER, OVERRUN_RECOVERING, OVERRUN_RESUMED, POLL_REPORT_SIZE_0_1,
        REPORT_ABORTED, REPORT_NONE, REPORT_OVERRUN, REPORT_SKIPPED, SKIP_AFTER_LOSS,
        SKIP_INTERRUPTED, SKIP_JOINED_MID_MESSAGE, SKIP_LOCAL_GAP, SKIP_MESSAGE_TOO_LARGE,
        SKIP_MISSING_END, SKIP_ORPHAN, SKIP_OTHER,
    };
    let defines = header_defines();
    for (name, value) in [
        ("KARYOS_REPORT_NONE", REPORT_NONE),
        ("KARYOS_REPORT_OVERRUN", REPORT_OVERRUN),
        ("KARYOS_REPORT_SKIPPED", REPORT_SKIPPED),
        ("KARYOS_REPORT_ABORTED", REPORT_ABORTED),
        ("KARYOS_OVERRUN_RESUMED", OVERRUN_RESUMED),
        ("KARYOS_OVERRUN_CLOSED", OVERRUN_CLOSED),
        ("KARYOS_OVERRUN_RECOVERING", OVERRUN_RECOVERING),
        ("KARYOS_OVERRUN_OTHER", OVERRUN_OTHER),
        ("KARYOS_SKIP_MESSAGE_TOO_LARGE", SKIP_MESSAGE_TOO_LARGE),
        ("KARYOS_SKIP_MISSING_END", SKIP_MISSING_END),
        ("KARYOS_SKIP_INTERRUPTED", SKIP_INTERRUPTED),
        ("KARYOS_SKIP_ORPHAN", SKIP_ORPHAN),
        ("KARYOS_SKIP_JOINED_MID_MESSAGE", SKIP_JOINED_MID_MESSAGE),
        ("KARYOS_SKIP_AFTER_LOSS", SKIP_AFTER_LOSS),
        ("KARYOS_SKIP_LOCAL_GAP", SKIP_LOCAL_GAP),
        ("KARYOS_SKIP_OTHER", SKIP_OTHER),
        ("KARYOS_POLL_REPORT_SIZE", POLL_REPORT_SIZE_0_1),
    ] {
        assert_eq!(defines[name], i64::from(value), "{name}");
    }
    // A report of nothing is all zeroes after its size.
    assert_eq!(REPORT_NONE, 0);
}

#[test]
fn the_header_states_the_outcome_kinds() {
    use crate::abi::{
        OUTCOME_ABORTED, OUTCOME_CONFIRMED_CANCELLED, OUTCOME_ENDED, OUTCOME_INTERRUPTED,
        OUTCOME_OUTCOMES_LOST, OUTCOME_RANGE, OUTCOME_REJECTED, OUTCOME_SUBMITTED, OUTCOME_UNKNOWN,
    };
    let defines = header_defines();
    for (name, value) in [
        ("SUBMITTED", OUTCOME_SUBMITTED),
        ("CONFIRMED_CANCELLED", OUTCOME_CONFIRMED_CANCELLED),
        ("UNKNOWN", OUTCOME_UNKNOWN),
        ("REJECTED", OUTCOME_REJECTED),
        ("ABORTED", OUTCOME_ABORTED),
        ("RANGE", OUTCOME_RANGE),
        ("INTERRUPTED", OUTCOME_INTERRUPTED),
        ("ENDED", OUTCOME_ENDED),
        ("OUTCOMES_LOST", OUTCOME_OUTCOMES_LOST),
    ] {
        assert_eq!(
            defines[&format!("KARYOS_OUTCOME_{name}")],
            i64::from(value),
            "{name}"
        );
    }
}

#[test]
fn the_header_states_the_subscription_option_constants() {
    use crate::abi::{REJOIN_AT_HEAD, REJOIN_CLOSE, ROLE_OBSERVER, ROLE_OPTIONAL, ROLE_REQUIRED};
    let defines = header_defines();
    assert_eq!(defines["KARYOS_ROLE_REQUIRED"], i64::from(ROLE_REQUIRED));
    assert_eq!(defines["KARYOS_ROLE_OPTIONAL"], i64::from(ROLE_OPTIONAL));
    assert_eq!(defines["KARYOS_ROLE_OBSERVER"], i64::from(ROLE_OBSERVER));
    assert_eq!(defines["KARYOS_REJOIN_AT_HEAD"], i64::from(REJOIN_AT_HEAD));
    assert_eq!(defines["KARYOS_REJOIN_CLOSE"], i64::from(REJOIN_CLOSE));
    // The wire codes of the roles (karyos_protocol::cnc), which the C codes
    // keep.
    assert_eq!([ROLE_REQUIRED, ROLE_OPTIONAL, ROLE_OBSERVER], [0, 1, 2]);
    // karyos#1433: the lanes a subscription reads. Lane 0 alone is 0, what
    // a struct too small for the field reads.
    use crate::abi::{LANES_EVERY, LANES_FIRST};
    assert_eq!(defines["KARYOS_LANES_FIRST"], i64::from(LANES_FIRST));
    assert_eq!(defines["KARYOS_LANES_EVERY"], i64::from(LANES_EVERY));
    assert_eq!([LANES_FIRST, LANES_EVERY], [0, 1]);
}

/// karyos#637: the strategy codes of
/// `karyos_client_add_publication_with_roles`, which keep the CnC's
/// (`AddNetworkPublicationWithRoles`, word 4).
#[test]
fn the_header_states_the_strategy_constants() {
    use crate::abi::{STRATEGY_MAX, STRATEGY_MIN, STRATEGY_TAGGED};
    let defines = header_defines();
    assert_eq!(defines["KARYOS_STRATEGY_MIN"], i64::from(STRATEGY_MIN));
    assert_eq!(defines["KARYOS_STRATEGY_MAX"], i64::from(STRATEGY_MAX));
    assert_eq!(
        defines["KARYOS_STRATEGY_TAGGED"],
        i64::from(STRATEGY_TAGGED)
    );
    assert_eq!([STRATEGY_MIN, STRATEGY_MAX, STRATEGY_TAGGED], [0, 1, 2]);
}

/// karyos#637: the admission codes of
/// `karyos_publication_network_admission`, which keep the CnC's
/// (`PublicationAdmission`, 1 to 3), with 0 for unknown.
#[test]
fn the_header_states_the_admission_constants() {
    use crate::abi::{
        ADMISSION_ENDPOINT_FAILED, ADMISSION_LOST_REQUIRED, ADMISSION_NOT_JOINED, ADMISSION_OPEN,
        ADMISSION_UNKNOWN,
    };
    use karyos_client::NetworkAdmission;
    let defines = header_defines();
    for (name, code) in [
        ("KARYOS_ADMISSION_UNKNOWN", ADMISSION_UNKNOWN),
        ("KARYOS_ADMISSION_OPEN", ADMISSION_OPEN),
        ("KARYOS_ADMISSION_NOT_JOINED", ADMISSION_NOT_JOINED),
        ("KARYOS_ADMISSION_LOST_REQUIRED", ADMISSION_LOST_REQUIRED),
        (
            "KARYOS_ADMISSION_ENDPOINT_FAILED",
            ADMISSION_ENDPOINT_FAILED,
        ),
    ] {
        assert_eq!(defines[name], i64::from(code), "{name}");
    }
    for (state, code) in [
        (NetworkAdmission::Open, ADMISSION_OPEN),
        (NetworkAdmission::NotJoined, ADMISSION_NOT_JOINED),
        (NetworkAdmission::LostRequired, ADMISSION_LOST_REQUIRED),
        (NetworkAdmission::EndpointFailed, ADMISSION_ENDPOINT_FAILED),
    ] {
        assert_eq!(state.code(), u64::from(code));
    }
}

/// The Cluster client's constants (karyos#698): its table bound, the
/// largest window, the reply codes both ways and the event kinds.
#[test]
fn the_header_states_the_cluster_constants() {
    use crate::api::cluster::{Kind, MAX_CLUSTER_CLIENTS, MAX_WINDOW};
    let defines = header_defines();
    assert_eq!(
        defines["KARYOS_MAX_CLUSTER_CLIENTS"],
        i64::from(MAX_CLUSTER_CLIENTS)
    );
    assert_eq!(defines["KARYOS_CLUSTER_MAX_WINDOW"], i64::from(MAX_WINDOW));
    for (name, code) in [
        ("APPLIED", crate::abi::CLUSTER_REPLY_APPLIED),
        ("RETAINED", crate::abi::CLUSTER_REPLY_RETAINED),
        ("DUPLICATE", crate::abi::CLUSTER_REPLY_DUPLICATE),
        ("TOO_LARGE", crate::abi::CLUSTER_REPLY_TOO_LARGE),
        ("SESSION_EXPIRED", crate::abi::CLUSTER_REPLY_SESSION_EXPIRED),
        ("WINDOW_FULL", crate::abi::CLUSTER_REPLY_WINDOW_FULL),
        (
            "PAYLOAD_MISMATCH",
            crate::abi::CLUSTER_REPLY_PAYLOAD_MISMATCH,
        ),
        ("OUT_OF_ORDER", crate::abi::CLUSTER_REPLY_OUT_OF_ORDER),
        ("REDIRECT", crate::abi::CLUSTER_REPLY_REDIRECT),
        (
            "REDIRECT_NO_LEADER",
            crate::abi::CLUSTER_REPLY_REDIRECT_NO_LEADER,
        ),
    ] {
        assert_eq!(
            defines[&format!("KARYOS_CLUSTER_REPLY_{name}")],
            i64::from(code),
            "{name}"
        );
        // Each code names one reply, which names the code back.
        let reply = crate::abi::cluster_reply(code).unwrap();
        assert_eq!(crate::abi::cluster_reply_code(reply), code, "{name}");
    }
    assert_eq!(crate::abi::cluster_reply(0), None);
    assert_eq!(crate::abi::cluster_reply(12), None);
    for (name, kind) in [
        ("COMPLETED", Kind::Completed),
        ("RESEND", Kind::Resend),
        ("UNKNOWN", Kind::Unknown),
        ("EXPIRED", Kind::Expired),
        ("STALE_GENERATION", Kind::StaleGeneration),
        ("FOREIGN_CLUSTER", Kind::ForeignCluster),
        ("BUSY", Kind::Busy),
        ("OUT_OF_ORDER", Kind::OutOfOrder),
        ("NO_LEADER", Kind::NoLeader),
        ("GENERATION_CHANGED", Kind::GenerationChanged),
        ("LEADER_CHANGED", Kind::LeaderChanged),
    ] {
        assert_eq!(
            defines[&format!("KARYOS_CLUSTER_EVENT_{name}")],
            i64::from(crate::abi::cluster_event_kind(kind)),
            "{name}"
        );
    }
}
