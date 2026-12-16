//! Attribute every crate-rooted module reference in crates/ax/src to the
//! top-level module it appears in, using syn (not a regex path scan, so
//! grouped imports, `super::` hops and `pub use` re-exports are resolved).
//!
//! Usage:
//!   module_edges <src-dir>            enforce the allowed list on stdin
//!   module_edges <src-dir> --report   print the full edge set
//!
//! Allowed-list lines: `from -> to` (one per line; `#` comments allowed).
//! Enforcement is bidirectional: a reported edge missing from the list and an
//! allowed row absent from the report are both violations. Edges from the
//! crate root are ignored. References to crate-root items (`VERSION`,
//! `command()`, …) are not module edges and are ignored; a `crate::` first
//! segment that is neither a known module nor a known root item is reported as
//! an unresolvable reference.
//!
//! Items and module files whose `#[cfg(...)]` attributes are satisfied only
//! when `test` is set are skipped: they are dead in every production
//! configuration, and the list is production-only. Paths inside macro token
//! streams are scanned for crate-rooted references (tokio `select!` arms hide
//! paths from the parsed tree); `use x::*` globs that reach outside their own
//! top-level module are violations, as are files whose top-level module is not
//! declared in lib.rs.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{ImplItem, Item, Meta, UseTree};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (src_dir, report) = match args.as_slice() {
        [dir] => (dir.as_str(), false),
        [dir, flag] if flag == "--report" => (dir.as_str(), true),
        _ => {
            eprintln!("usage: module_edges <src-dir> [--report]");
            std::process::exit(2);
        }
    };
    let mut allowed_input = String::new();
    io::stdin().read_to_string(&mut allowed_input).unwrap();
    let mut allowed: BTreeSet<(String, String)> = BTreeSet::new();
    for raw in allowed_input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split("->");
        let from = parts.next().unwrap_or("").trim().to_string();
        let to = parts.next().unwrap_or("").trim().to_string();
        if from.is_empty() || to.is_empty() || parts.next().is_some() {
            eprintln!("bad allowed line: {raw}");
            std::process::exit(2);
        }
        allowed.insert((from, to));
    }

    match check(Path::new(src_dir), &allowed, report) {
        Ok(outcome) => {
            for line in &outcome.output {
                println!("{line}");
            }
            if !report && outcome.failed {
                std::process::exit(1);
            }
        }
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    }
}

struct Outcome {
    failed: bool,
    output: Vec<String>,
}

fn check(
    src: &Path,
    allowed: &BTreeSet<(String, String)>,
    report: bool,
) -> Result<Outcome, String> {
    let lib = src.join("lib.rs");
    let lib_text = fs::read_to_string(&lib)
        .map_err(|error| format!("cannot read {}: {error}", lib.display()))?;
    let lib_file = syn::parse_file(&lib_text)
        .map_err(|error| format!("cannot parse {}: {error}", lib.display()))?;

    // Top-level module names come from the filesystem.
    let mut known_modules: BTreeSet<String> = BTreeSet::new();
    for entry in
        fs::read_dir(src).map_err(|error| format!("cannot read {}: {error}", src.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", src.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() {
            known_modules.insert(name);
        } else if let Some(stem) = name.strip_suffix(".rs") {
            if stem != "lib" && stem != "main" {
                known_modules.insert(stem.to_string());
            }
        }
    }

    let root_items = collect_root_items(&lib_file);

    // Top-level modules lib.rs declares in production. A file whose chain
    // starts anywhere else is not reachable from the crate root, so its edges
    // cannot be trusted.
    let mut declared_tops: BTreeSet<String> = BTreeSet::new();
    for item in &lib_file.items {
        if let Item::Mod(module) = item {
            if cfg_requires_test(&module.attrs) {
                continue;
            }
            let name = module.ident.to_string();
            if src.join(format!("{name}.rs")).is_file() || src.join(&name).join("mod.rs").is_file()
            {
                declared_tops.insert(name);
            }
        }
    }

    let mut files: Vec<PathBuf> = Vec::new();
    collect_rs(src, &mut files);

    // Files declared only under a test-gated `mod` are test-only: their
    // contents carry no cfg attrs of their own, so the declaration gates
    // them. Skip them outright.
    let mut test_only: BTreeSet<PathBuf> = BTreeSet::new();
    // A pass declares the files of the test-gated modules of every file;
    // a file inside a test-only file is test-only too, so passes repeat
    // until the set stops growing.
    loop {
        let known = test_only.len();
        for file in &files {
            let inherited = test_only.contains(file);
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            let Ok(ast) = syn::parse_file(&text) else {
                continue;
            };
            // A submodule of `x.rs` (file module) lives in `x/`, a submodule of
            // `x/mod.rs` lives next to it. lib.rs and main.rs declare modules
            // directly under the source root: there is no `lib/` directory.
            let parent = file.parent().unwrap_or(Path::new("."));
            let base = match file.file_name().and_then(|n| n.to_str()) {
                Some("mod.rs") => parent.to_path_buf(),
                Some("lib.rs" | "main.rs") if parent == src => parent.to_path_buf(),
                _ => parent.join(file.file_stem().unwrap_or_default()),
            };
            for item in &ast.items {
                if let Item::Mod(module) = item {
                    if module.content.is_none() && (inherited || cfg_requires_test(&module.attrs)) {
                        let mut path = base.join(format!("{}.rs", module.ident));
                        if !path.is_file() {
                            path = base.join(module.ident.to_string()).join("mod.rs");
                        }
                        if path.is_file() {
                            test_only.insert(path);
                        }
                    }
                }
            }
        }
        if test_only.len() == known {
            break;
        }
    }

    let mut all_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut violations: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    let mut globs: Vec<String> = Vec::new();
    let mut undeclared: Vec<String> = Vec::new();

    for file in &files {
        if test_only.contains(file) {
            continue;
        }
        let chain = module_chain(src, file);
        if chain.is_empty() {
            continue; // lib.rs / main.rs: crate root, exempt from direction
        }
        if !declared_tops.contains(&chain[0]) {
            undeclared.push(format!(
                "undeclared file: {} (top module '{}' is not declared in lib.rs)",
                file.display(),
                chain[0]
            ));
        }
        let text = fs::read_to_string(file)
            .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
        let ast = syn::parse_file(&text)
            .map_err(|error| format!("cannot parse {}: {error}", file.display()))?;
        let mut checker = Checker {
            file: file.to_string_lossy().to_string(),
            chain,
            known: &known_modules,
            root_items: &root_items,
            edges: BTreeSet::new(),
            unknowns: Vec::new(),
            globs: Vec::new(),
        };
        checker.visit_file(&ast);
        for (a, b) in &checker.edges {
            all_edges.insert((a.clone(), b.clone()));
            if !report && !allowed.contains(&(a.clone(), b.clone())) {
                violations.push(format!("{a} -> {b}  (via {})", checker.file));
            }
        }
        unknowns.extend(checker.unknowns);
        globs.extend(checker.globs);
    }

    let mut output: Vec<String> = Vec::new();
    let mut failed = false;
    if report {
        let mut sorted: Vec<&(String, String)> = all_edges.iter().collect();
        sorted.sort();
        for (a, b) in &sorted {
            output.push(format!("{a} -> {b}"));
        }
        output.push(format!("# {} edges", sorted.len()));
        for unknown in &unknowns {
            output.push(format!("unresolvable: {unknown}"));
        }
        for glob in &globs {
            output.push(format!("glob: {glob}"));
        }
        for line in &undeclared {
            output.push(line.clone());
        }
    } else {
        for violation in &violations {
            output.push(format!("violation: {violation}"));
            failed = true;
        }
        for (a, b) in allowed {
            if !all_edges.contains(&(a.clone(), b.clone())) {
                output.push(format!("stale allowed row: {a} -> {b}"));
                failed = true;
            }
        }
        for unknown in &unknowns {
            output.push(format!("unresolvable: {unknown}"));
            failed = true;
        }
        for glob in &globs {
            output.push(format!("glob: {glob}"));
            failed = true;
        }
        for line in &undeclared {
            output.push(line.clone());
            failed = true;
        }
        if !failed {
            output.push(format!(
                "ok: {} edges checked against {} allowed",
                all_edges.len(),
                allowed.len()
            ));
        }
    }
    Ok(Outcome { failed, output })
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Module chain for a file: `messaging/v1/scheduler.rs` -> ["messaging",
/// "v1", "scheduler"], `messaging/v1/mod.rs` -> ["messaging", "v1"];
/// lib.rs/main.rs at the root -> empty (crate root).
fn module_chain(src: &Path, file: &Path) -> Vec<String> {
    let rel = file.strip_prefix(src).expect("file under src");
    let parts: Vec<String> = rel
        .components()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .collect();
    let Some(last) = parts.last() else {
        return Vec::new();
    };
    if last == "mod.rs" {
        // `x/mod.rs` is the module `x`; the file name adds no component.
        return parts[..parts.len() - 1].to_vec();
    }
    let Some(stem) = last.strip_suffix(".rs") else {
        return Vec::new();
    };
    let mut chain: Vec<String> = parts[..parts.len() - 1].to_vec();
    if chain.is_empty() && (stem == "lib" || stem == "main") {
        return Vec::new();
    }
    chain.push(stem.to_string());
    chain
}

/// Crate-root items are everything lib.rs declares that is not a module file,
/// including names bound by a root `use` that is visible beyond its own
/// module (`pub use origin::OriginArgs`, `pub(crate) use ax_platform as
/// platform;`) and the names of inline `mod name { ... }` declarations. A
/// plain private `use name;` is deliberately not registered: a reference to
/// such a name is reported as unresolvable (fail-safe) rather than silently
/// ignored.
fn collect_root_items(lib_file: &syn::File) -> BTreeSet<String> {
    let mut root_items: BTreeSet<String> = BTreeSet::new();
    for item in &lib_file.items {
        let name = match item {
            Item::Fn(function) => Some(function.sig.ident.to_string()),
            Item::Const(constant) => Some(constant.ident.to_string()),
            Item::Static(stat) => Some(stat.ident.to_string()),
            Item::Type(ty) => Some(ty.ident.to_string()),
            Item::Struct(structure) => Some(structure.ident.to_string()),
            Item::Enum(enumeration) => Some(enumeration.ident.to_string()),
            Item::Union(union) => Some(union.ident.to_string()),
            Item::Trait(trait_) => Some(trait_.ident.to_string()),
            Item::Macro(macro_) => macro_.ident.as_ref().map(|ident| ident.to_string()),
            Item::Mod(module) if module.content.is_some() => Some(module.ident.to_string()),
            _ => None,
        };
        if let Some(name) = name {
            root_items.insert(name);
        }
        if let Item::Use(use_) = item {
            // Any non-inherited visibility exposes the binding to paths from
            // other modules, not only `pub`: `pub(crate) use ax_platform as
            // platform;` registers `platform` exactly as a module would.
            // `pub(self)` is included too: it is private in real Rust, but
            // registering it errs on the permissive side and such a use cannot
            // be referenced by descendants anyway.
            if !matches!(use_.vis, syn::Visibility::Inherited) {
                collect_use_names(&mut root_items, &use_.tree);
            }
        }
    }
    root_items
}

/// Names a `pub use` tree binds at the crate root (`Thing as Alias` binds
/// `Alias`, not `Thing`).
fn collect_use_names(out: &mut BTreeSet<String>, tree: &UseTree) {
    match tree {
        UseTree::Path(path) => collect_use_names(out, &path.tree),
        UseTree::Name(name) => {
            out.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) => {
            out.insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => {}
        UseTree::Group(group) => {
            for item in &group.items {
                collect_use_names(out, item);
            }
        }
    }
}

/// A free boolean leaf in a cfg expression: `feature = "x"`, an unknown
/// `key = "value"`, or a bare name such as `miri`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum FreeLeaf {
    Name(String),
    KeyValue(String, String),
}

// Target worlds: the platform leaves are exact over these four assignments.
// macOS and Linux differ only in `target_os`; world 3 is neither Unix nor
// Windows (for example wasm).
const MACOS_WORLD: u8 = 0;
const LINUX_WORLD: u8 = 1;
const WINDOWS_WORLD: u8 = 2;
const WORLD_COUNT: u8 = 4;

fn is_unix_world(world: u8) -> bool {
    matches!(world, MACOS_WORLD | LINUX_WORLD)
}

fn is_windows_world(world: u8) -> bool {
    world == WINDOWS_WORLD
}

/// One concrete evaluation context: a target world, the value of `test`, and
/// an assignment of the free leaves.
struct CfgContext<'a> {
    world: u8,
    test: bool,
    free_indices: &'a BTreeMap<FreeLeaf, usize>,
    free_bits: u32,
}

impl CfgContext<'_> {
    fn free(&self, leaf: &FreeLeaf) -> bool {
        let Some(index) = self.free_indices.get(leaf) else {
            return false;
        };
        (self.free_bits >> *index) & 1 == 1
    }
}

/// True iff every satisfying assignment of the given cfg attributes requires
/// `test` to be set, that is the item or module file is dead in every
/// production configuration.
///
/// `test`, `unix`, `windows`, `target_os` and `target_family` are modelled
/// exactly; every other leaf (`feature = "x"`, unknown keys, bare names) is
/// free. With more than 10 free leaves the item is conservatively treated as
/// production (returns false) rather than skipped.
fn cfg_requires_test(attrs: &[syn::Attribute]) -> bool {
    let mut metas: Vec<Meta> = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("cfg") {
            continue;
        }
        let Ok(list) = attr.meta.require_list() else {
            return false;
        };
        let Ok(meta) = list.parse_args::<Meta>() else {
            return false;
        };
        metas.push(meta);
    }
    let mut free_indices: BTreeMap<FreeLeaf, usize> = BTreeMap::new();
    for meta in &metas {
        gather_free_leaves(meta, &mut free_indices);
    }
    if free_indices.len() > 10 {
        return false;
    }
    for world in 0..WORLD_COUNT {
        for free_bits in 0..(1u32 << free_indices.len()) {
            let context = CfgContext {
                world,
                test: false,
                free_indices: &free_indices,
                free_bits,
            };
            if metas.iter().all(|meta| eval_cfg(meta, &context)) {
                return false;
            }
        }
    }
    true
}

fn gather_free_leaves(meta: &Meta, free: &mut BTreeMap<FreeLeaf, usize>) {
    match meta {
        Meta::Path(path) => match path.get_ident().map(|ident| ident.to_string()).as_deref() {
            Some("test" | "unix" | "windows") => {}
            Some(name) => intern_free(free, FreeLeaf::Name(name.to_string())),
            None => intern_free(free, FreeLeaf::Name(path_key(path))),
        },
        Meta::NameValue(name_value) => {
            let key = path_key(&name_value.path);
            let value = cfg_value(&name_value.value);
            match (key.as_str(), value.as_deref()) {
                ("target_os", Some("macos" | "linux" | "windows")) => {}
                ("target_family", Some("unix" | "windows")) => {}
                (_, Some(value)) => {
                    intern_free(free, FreeLeaf::KeyValue(key, value.to_string()));
                }
                (_, None) => intern_free(free, FreeLeaf::KeyValue(key, String::new())),
            }
        }
        Meta::List(list) => match list
            .path
            .get_ident()
            .map(|ident| ident.to_string())
            .as_deref()
        {
            Some("all" | "any") => match nested_metas(list) {
                Some(metas) => {
                    for meta in &metas {
                        gather_free_leaves(meta, free);
                    }
                }
                None => intern_free(free, list_fallback(list)),
            },
            Some("not") => match nested_metas(list) {
                Some(metas) if metas.len() == 1 => gather_free_leaves(&metas[0], free),
                _ => intern_free(free, list_fallback(list)),
            },
            _ => intern_free(free, list_fallback(list)),
        },
    }
}

fn eval_cfg(meta: &Meta, context: &CfgContext) -> bool {
    match meta {
        Meta::Path(path) => match path.get_ident().map(|ident| ident.to_string()).as_deref() {
            Some("test") => context.test,
            Some("unix") => is_unix_world(context.world),
            Some("windows") => is_windows_world(context.world),
            Some(name) => context.free(&FreeLeaf::Name(name.to_string())),
            None => context.free(&FreeLeaf::Name(path_key(path))),
        },
        Meta::NameValue(name_value) => {
            let key = path_key(&name_value.path);
            let value = cfg_value(&name_value.value);
            match (key.as_str(), value.as_deref()) {
                ("target_os", Some("macos")) => context.world == MACOS_WORLD,
                ("target_os", Some("linux")) => context.world == LINUX_WORLD,
                ("target_os", Some("windows")) => context.world == WINDOWS_WORLD,
                ("target_family", Some("unix")) => is_unix_world(context.world),
                ("target_family", Some("windows")) => is_windows_world(context.world),
                (_, Some(value)) => context.free(&FreeLeaf::KeyValue(key, value.to_string())),
                (_, None) => context.free(&FreeLeaf::KeyValue(key, String::new())),
            }
        }
        Meta::List(list) => match list
            .path
            .get_ident()
            .map(|ident| ident.to_string())
            .as_deref()
        {
            Some("all") => match nested_metas(list) {
                Some(metas) => metas.iter().all(|meta| eval_cfg(meta, context)),
                None => context.free(&list_fallback(list)),
            },
            Some("any") => match nested_metas(list) {
                Some(metas) => metas.iter().any(|meta| eval_cfg(meta, context)),
                None => context.free(&list_fallback(list)),
            },
            Some("not") => match nested_metas(list) {
                Some(metas) if metas.len() == 1 => !eval_cfg(&metas[0], context),
                _ => context.free(&list_fallback(list)),
            },
            _ => context.free(&list_fallback(list)),
        },
    }
}

fn intern_free(free: &mut BTreeMap<FreeLeaf, usize>, leaf: FreeLeaf) {
    if !free.contains_key(&leaf) {
        let index = free.len();
        free.insert(leaf, index);
    }
}

fn nested_metas(list: &syn::MetaList) -> Option<Punctuated<Meta, syn::token::Comma>> {
    list.parse_args_with(Punctuated::<Meta, syn::token::Comma>::parse_terminated)
        .ok()
}

fn list_fallback(list: &syn::MetaList) -> FreeLeaf {
    FreeLeaf::Name(format!("cfg({})", path_key(&list.path)))
}

fn path_key(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn cfg_value(expr: &syn::Expr) -> Option<String> {
    let syn::Expr::Lit(expr_lit) = expr else {
        return None;
    };
    Some(match &expr_lit.lit {
        syn::Lit::Str(string) => string.value(),
        syn::Lit::ByteStr(bytes) => String::from_utf8_lossy(&bytes.value()).into_owned(),
        syn::Lit::Int(int) => int.base10_digits().to_string(),
        syn::Lit::Float(float) => float.base10_digits().to_string(),
        syn::Lit::Bool(boolean) => boolean.value().to_string(),
        syn::Lit::Char(character) => character.value().to_string(),
        syn::Lit::Byte(byte) => byte.value().to_string(),
        syn::Lit::Verbatim(tokens) => tokens.to_string(),
        _ => return None,
    })
}

fn item_attrs(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        Item::Verbatim(_) => &[],
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[syn::Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

struct Checker<'a> {
    file: String,
    chain: Vec<String>,
    known: &'a BTreeSet<String>,
    root_items: &'a BTreeSet<String>,
    edges: BTreeSet<(String, String)>,
    unknowns: Vec<String>,
    globs: Vec<String>,
}

impl<'a> Checker<'a> {
    fn top(&self) -> &str {
        &self.chain[0]
    }

    fn attribute(&mut self, segs: &[String], line: usize) {
        let Some(first) = segs.first() else { return };
        if segs.len() < 2 {
            return; // `crate` alone
        }
        let target = match first.as_str() {
            "crate" | "ax" => segs[1].clone(),
            "super" => {
                let k = segs.iter().take_while(|s| s.as_str() == "super").count();
                if segs.len() == k {
                    return; // only `super` segments, nothing to attribute
                }
                if k < self.chain.len() {
                    return; // resolves inside this file's top-level module
                }
                segs[k].clone()
            }
            _ => return, // external crate path
        };
        if self.root_items.contains(&target) {
            return; // crate-root item, outside the module graph
        }
        if !self.known.contains(&target) {
            self.unknowns.push(format!(
                "{}:{line}: crate::{} (not a top-level module or root item)",
                self.file,
                segs[1..].join("::")
            ));
            return;
        }
        self.edges.insert((self.top().to_string(), target));
    }
}

impl<'a> Visit<'a> for Checker<'a> {
    fn visit_item(&mut self, item: &'a Item) {
        if cfg_requires_test(item_attrs(item)) {
            return;
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'a ImplItem) {
        if cfg_requires_test(impl_item_attrs(item)) {
            return;
        }
        syn::visit::visit_impl_item(self, item);
    }

    fn visit_use_tree(&mut self, tree: &'a UseTree) {
        let line = tree.span().start().line;
        self.walk_use(&mut Vec::new(), tree, line);
    }

    fn visit_path(&mut self, path: &'a syn::Path) {
        let line = path.span().start().line;
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        self.attribute(&segs, line);
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'a syn::Macro) {
        // Paths inside macro token streams are invisible to the parsed tree
        // (e.g. tokio::select! arms). Walk the tokens for crate-rooted
        // references so those edges are attributed too. The macro's own path
        // is visited by the default implementation afterwards.
        self.scan_tokens(mac.tokens.clone());
        syn::visit::visit_macro(self, mac);
    }
}

impl<'a> Checker<'a> {
    /// Walk a token stream for `crate::X`, `ax::X` and `super::…::X`
    /// sequences, attributing X the same way parsed paths are. Only
    /// idents followed by `::` are matched; literals and everything else
    /// are skipped.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        use proc_macro2::{Delimiter, TokenTree};
        let vec: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0;
        while i < vec.len() {
            match &vec[i] {
                TokenTree::Group(group) => {
                    if group.delimiter() != Delimiter::None {
                        self.scan_tokens(group.stream());
                    }
                    i += 1;
                }
                TokenTree::Ident(ident) => {
                    let first = ident.to_string();
                    let normalized = if first == "$crate" {
                        "crate".to_string()
                    } else {
                        first.clone()
                    };
                    if normalized == "crate" || normalized == "ax" || normalized == "super" {
                        let mut segs = vec![normalized];
                        let mut j = i + 1;
                        while j + 2 < vec.len()
                            && matches!(&vec[j], TokenTree::Punct(p) if p.as_char() == ':')
                            && matches!(&vec[j + 1], TokenTree::Punct(p) if p.as_char() == ':')
                        {
                            if let TokenTree::Ident(next) = &vec[j + 2] {
                                segs.push(next.to_string());
                                j += 3;
                            } else {
                                break;
                            }
                        }
                        let line = ident.span().start().line;
                        self.attribute(&segs, line);
                        i = j;
                    } else {
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
    }
}

impl<'a> Checker<'a> {
    fn walk_use(&mut self, prefix: &mut Vec<String>, tree: &'a UseTree, line: usize) {
        match tree {
            UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.walk_use(prefix, &path.tree, line);
                prefix.pop();
            }
            UseTree::Name(name) => {
                prefix.push(name.ident.to_string());
                self.attribute(prefix, line);
                prefix.pop();
            }
            UseTree::Rename(rename) => {
                prefix.push(rename.ident.to_string());
                self.attribute(prefix, line);
                prefix.pop();
            }
            UseTree::Glob(_) => {
                // Only globs reaching outside this file's top-level module
                // can hide a cross-module edge; external-crate and
                // self-resolving globs are noise.
                let reaches_out = match prefix.first().map(String::as_str) {
                    Some("crate" | "ax") => {
                        let target_top = prefix.get(1).map(String::as_str);
                        target_top != Some(self.top())
                    }
                    Some("super") => {
                        let k = prefix.iter().take_while(|s| s.as_str() == "super").count();
                        k > self.chain.len() - 1
                    }
                    _ => false,
                };
                if reaches_out {
                    self.globs
                        .push(format!("{}: use {}::*;", self.file, prefix.join("::")));
                }
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.walk_use(prefix, item, line);
                }
            }
        }
    }
}
