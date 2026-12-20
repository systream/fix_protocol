use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};

use roxmltree::{Document, Node};

const SPECS_DIR: &str = "specs";

#[derive(Debug, Clone)]
struct FieldDef {
    tag: u32,
    name: String,
    field_type: String,
    values: Vec<(String, String)>, // (enum_wire_value, description)
    associated_data_field: Option<String>,
}

#[derive(Debug, Clone)]
enum ItemKind {
    Field {
        field_name: String,
        tag: u32,
        rust_type: RustType,
        auto_len_tag: Option<u32>,
    },
    Group {
        group_name: String,
        num_tag: u32,
        entry_struct: String,
    },
}

#[derive(Debug, Clone)]
struct StructItem {
    required: bool,
    kind: ItemKind,
}

#[derive(Debug, Clone)]
enum RustType {
    Bool,
    I64,
    U64,
    U8,
    Char,
    FixFloat,
    FixTimestamp,
    String,
    Enum(String),
    MultiEnum(String),
}

#[derive(Debug, Clone)]
struct GroupGen {
    struct_name: String,
    items: Vec<StructItem>,
}

#[derive(Debug, Clone)]
struct MessageGen {
    struct_name: String,
    msg_type: String,
    items: Vec<StructItem>,
}

struct GeneratedSpec {
    mod_name: String,
    file_name: String,
    spec_path: String,
    display_version: String,
    msg_types: Vec<String>,
}

fn main() {
    println!("cargo:rerun-if-changed={SPECS_DIR}");
    println!("cargo:rerun-if-changed=build.rs");

    let spec_files = discover_spec_files(Path::new(SPECS_DIR));
    if spec_files.is_empty() {
        panic!("no .xml specification files found in `{SPECS_DIR}/`");
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut generated_specs: Vec<GeneratedSpec> = Vec::with_capacity(spec_files.len());
    let mut seen_mod_names: HashMap<String, String> = HashMap::new();

    for spec_path in spec_files {
        let display_path = spec_path.to_string_lossy().replace('\\', "/");
        println!("cargo:rerun-if-changed={display_path}");

        let stem = spec_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_else(|| panic!("invalid UTF-8 spec filename: {}", spec_path.display()));
        let mod_name = file_stem_to_mod_name(stem);
        if let Some(prev) = seen_mod_names.insert(mod_name.clone(), display_path.clone()) {
            panic!(
                "duplicate module name `{mod_name}` derived from `{prev}` and `{display_path}`"
            );
        }

        let spec = generate_spec(&spec_path, &display_path, &mod_name, &out_dir);
        generated_specs.push(spec);
    }

    emit_specs_index(&out_dir, &generated_specs);
}

fn discover_spec_files(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read specs directory `{}`: {e}", dir.display()));
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("failed to read dir entry: {e}"));
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
        {
            files.push(path);
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files
}

fn file_stem_to_mod_name(stem: &str) -> String {
    let mut out = String::with_capacity(stem.len());
    let mut prev_underscore = false;
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        panic!("could not derive a valid Rust module name from spec filename stem `{stem}`");
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

fn generate_spec(
    spec_path: &Path,
    display_path: &str,
    mod_name: &str,
    out_dir: &Path,
) -> GeneratedSpec {
    let xml = fs::read_to_string(spec_path)
        .unwrap_or_else(|e| panic!("failed to read {display_path}: {e}"));
    let doc = Document::parse(&xml)
        .unwrap_or_else(|e| panic!("failed to parse {display_path}: {e}"));
    let root = doc.root_element();

    let fix_type = root.attribute("type").unwrap_or("FIX");
    let major = root.attribute("major").unwrap_or("4");
    let minor = root.attribute("minor").unwrap_or("4");
    let begin_string = format!("{fix_type}.{major}.{minor}");
    let display_version = format!("{fix_type} {major}.{minor}");

    let fields_node = find_child(root, "fields", display_path);
    let header_node = find_child(root, "header", display_path);
    let trailer_node = find_child(root, "trailer", display_path);
    let messages_node = find_child(root, "messages", display_path);
    let components_node = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "components");

    // 1. Parse all field definitions.
    let mut fields_ordered: Vec<FieldDef> = Vec::new();
    let mut fields_by_name: HashMap<String, usize> = HashMap::new();

    for child in fields_node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() != "field" {
            continue;
        }
        let tag: u32 = child
            .attribute("number")
            .expect("field number")
            .parse()
            .expect("numeric tag");
        let name = child.attribute("name").expect("field name").to_string();
        let field_type = child
            .attribute("type")
            .expect("field type")
            .to_ascii_uppercase();

        let mut values = Vec::new();
        for v in child.children().filter(|n| n.is_element()) {
            if v.tag_name().name() == "value" {
                let wire = v.attribute("enum").expect("enum attr").to_string();
                let desc = v.attribute("description").unwrap_or(&wire).to_string();
                values.push((wire, desc));
            }
        }

        let idx = fields_ordered.len();
        fields_by_name.insert(name.clone(), idx);
        fields_ordered.push(FieldDef {
            tag,
            name,
            field_type,
            values,
            associated_data_field: None,
        });
    }

    // 2. Detect LENGTH -> DATA field pairs.
    let mut len_to_data: HashMap<String, String> = HashMap::new();
    collect_len_data_pairs(header_node, &fields_by_name, &fields_ordered, &mut len_to_data);
    collect_len_data_pairs(trailer_node, &fields_by_name, &fields_ordered, &mut len_to_data);
    collect_len_data_pairs(messages_node, &fields_by_name, &fields_ordered, &mut len_to_data);
    if let Some(comp_node) = components_node {
        collect_len_data_pairs(comp_node, &fields_by_name, &fields_ordered, &mut len_to_data);
    }
    for (len_name, data_name) in len_to_data {
        if let Some(&idx) = fields_by_name.get(&len_name) {
            fields_ordered[idx].associated_data_field = Some(data_name);
        }
    }

    // 3. Index components.
    let mut comp_nodes: HashMap<&str, Node<'_, '_>> = HashMap::new();
    if let Some(comp_node) = components_node {
        for child in comp_node.children().filter(|n| n.is_element()) {
            if child.tag_name().name() == "component" {
                let name = child.attribute("name").expect("component name");
                comp_nodes.insert(name, child);
            }
        }
    }

    // 4. Count occurrences of each `<group name='...'>` definition across header/messages/components
    //    so uniquely defined groups get short names (`NoPartyIDsEntry`) and reused group names
    //    with distinct schemas get owner-qualified names (`LegOrdGrpNoLegsEntry`).
    let mut group_name_counts: HashMap<String, usize> = HashMap::new();
    count_group_defs(header_node, &mut group_name_counts);
    for m in messages_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
    {
        count_group_defs(m, &mut group_name_counts);
    }
    if let Some(comp_node) = components_node {
        for c in comp_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "component")
        {
            count_group_defs(c, &mut group_name_counts);
        }
    }

    // 5. Compile all group definitions and message definitions.
    let mut group_gens: Vec<GroupGen> = Vec::new();
    let mut emitted_groups: HashSet<String> = HashSet::new();

    // Also compile header groups (e.g. NoHopsEntry).
    let mut visiting = Vec::new();
    let _header_items = expand_struct_items(
        header_node,
        "Header",
        true,
        &fields_by_name,
        &fields_ordered,
        &comp_nodes,
        &group_name_counts,
        &mut visiting,
        &mut group_gens,
        &mut emitted_groups,
    );

    let mut message_gens: Vec<MessageGen> = Vec::new();
    for m in messages_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
    {
        let name = m.attribute("name").expect("message name").to_string();
        let msg_type = m.attribute("msgtype").expect("msgtype").to_string();
        let items = expand_struct_items(
            m,
            &name,
            true,
            &fields_by_name,
            &fields_ordered,
            &comp_nodes,
            &group_name_counts,
            &mut visiting,
            &mut group_gens,
            &mut emitted_groups,
        );
        message_gens.push(MessageGen {
            struct_name: name,
            msg_type,
            items,
        });
    }

    // 6. Generate Rust source file for this spec.
    let mut out = String::with_capacity(512 * 1024);
    writeln!(
        out,
        "// @generated by build.rs from {display_path}. Do not edit by hand."
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "/// Wire `BeginString` (tag 8) for {display_version} generated from `{display_path}`."
    )
    .unwrap();
    writeln!(out, "pub const BEGIN_STRING: &str = {begin_string:?};\n").unwrap();
    writeln!(
        out,
        "pub use crate::builder::{{AddGroupEntry, Missing, NonEmpty, NonEmptyIter, Set, WithField}};"
    )
    .unwrap();
    writeln!(
        out,
        "/// High-performance, compile-time-backed {display_version} decoder and validator."
    )
    .unwrap();
    writeln!(
        out,
        "pub type FastValidator = crate::fast_validator::SpecFastValidator<static_spec::Spec>;\n"
    )
    .unwrap();

    emit_tags_module(&mut out, &fields_ordered, &display_version, display_path);
    emit_msg_types_module(&mut out, &message_gens, &display_version, display_path);
    emit_fields_module(&mut out, &fields_ordered, &display_version);
    emit_enums_module(&mut out, &fields_ordered, &display_version, display_path);
    emit_groups_module(&mut out, &group_gens, &display_version, display_path);
    emit_messages_module(&mut out, &message_gens, &display_version, display_path);
    emit_static_spec_module(
        &mut out,
        &begin_string,
        header_node,
        trailer_node,
        messages_node,
        &fields_by_name,
        &fields_ordered,
        &comp_nodes,
    );

    writeln!(out, "pub use enums::*;").unwrap();
    writeln!(out, "pub use fields::*;").unwrap();
    writeln!(out, "pub use groups::*;").unwrap();
    writeln!(out, "pub use messages::*;").unwrap();

    let file_name = format!("{mod_name}_generated.rs");
    let dest = out_dir.join(&file_name);
    fs::write(&dest, out).unwrap_or_else(|e| panic!("failed to write {}: {e}", dest.display()));

    let msg_types = message_gens.into_iter().map(|m| m.msg_type).collect();
    GeneratedSpec {
        mod_name: mod_name.to_string(),
        file_name,
        spec_path: display_path.to_string(),
        display_version,
        msg_types,
    }
}

fn emit_specs_index(out_dir: &Path, specs: &[GeneratedSpec]) {
    let mut out = String::with_capacity(4096);
    writeln!(
        out,
        "// @generated by build.rs from `{SPECS_DIR}/*.xml`. Do not edit by hand.\n"
    )
    .unwrap();

    for spec in specs {
        writeln!(
            out,
            "/// Compile-time generated {} types, enums, repeating group entries, typestate message builders, and `FastValidator`.",
            spec.display_version
        )
        .unwrap();
        writeln!(out, "///").unwrap();
        writeln!(
            out,
            "/// Generated automatically by `build.rs` from `{}`.",
            spec.spec_path
        )
        .unwrap();
        writeln!(out, "#[allow(clippy::all)]").unwrap();
        writeln!(out, "pub mod {} {{", spec.mod_name).unwrap();
        writeln!(
            out,
            "    include!(concat!(env!(\"OUT_DIR\"), \"/{}\"));",
            spec.file_name
        )
        .unwrap();
        writeln!(out, "}}\n").unwrap();
    }

    // Backwards-compatible crate-root `FastValidator` alias (defaults to `fix44` if present).
    let default_spec = specs
        .iter()
        .find(|s| s.mod_name == "fix44")
        .unwrap_or(&specs[0]);
    writeln!(
        out,
        "/// Default compile-time-backed `FastValidator` (aliases `{}::FastValidator`).",
        default_spec.mod_name
    )
    .unwrap();
    writeln!(
        out,
        "pub type FastValidator = {}::FastValidator;\n",
        default_spec.mod_name
    )
    .unwrap();

    // Shared O(1) interner across all known MsgTypes from every discovered spec.
    let mut all_msg_types: BTreeSet<&str> = BTreeSet::new();
    for spec in specs {
        for mt in &spec.msg_types {
            all_msg_types.insert(mt.as_str());
        }
    }
    writeln!(out, "#[inline]").unwrap();
    writeln!(
        out,
        "pub(crate) fn intern_known_msg_type(raw: &[u8]) -> Option<&'static str> {{"
    )
    .unwrap();
    writeln!(out, "    match raw {{").unwrap();
    for mt in all_msg_types {
        writeln!(out, "        b{mt:?} => Some({mt:?}),").unwrap();
    }
    writeln!(out, "        _ => None,").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();

    let dest = out_dir.join("specs_generated.rs");
    fs::write(&dest, out).unwrap_or_else(|e| panic!("failed to write {}: {e}", dest.display()));
}

fn find_child<'a, 'input>(parent: Node<'a, 'input>, tag: &str, spec_path: &str) -> Node<'a, 'input> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .unwrap_or_else(|| panic!("missing <{tag}> in {spec_path}"))
}

fn is_required(node: Node<'_, '_>) -> bool {
    matches!(node.attribute("required"), Some("Y" | "y"))
}

fn collect_len_data_pairs(
    node: Node<'_, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    pairs: &mut HashMap<String, String>,
) {
    let mut prev_len: Option<String> = None;
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() == "field" {
            if let Some(name) = child.attribute("name")
                && let Some(&idx) = fields_by_name.get(name)
            {
                let f = &fields[idx];
                if let Some(ref len_name) = prev_len
                    && f.field_type == "DATA"
                {
                    pairs.insert(len_name.clone(), f.name.clone());
                }
                prev_len = if f.field_type == "LENGTH" {
                    Some(f.name.clone())
                } else {
                    None
                };
                continue;
            }
            prev_len = None;
        } else {
            prev_len = None;
            collect_len_data_pairs(child, fields_by_name, fields, pairs);
        }
    }
}

fn count_group_defs(node: Node<'_, '_>, counts: &mut HashMap<String, usize>) {
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() == "group" {
            let name = child.attribute("name").expect("group name").to_string();
            *counts.entry(name).or_insert(0) += 1;
            count_group_defs(child, counts);
        }
    }
}

fn group_entry_struct_name(
    owner: &str,
    group_name: &str,
    counts: &HashMap<String, usize>,
) -> String {
    if counts.get(group_name).copied().unwrap_or(0) > 1 {
        format!("{owner}{group_name}Entry")
    } else {
        format!("{group_name}Entry")
    }
}

fn rust_type_for_field(f: &FieldDef) -> RustType {
    if f.field_type == "BOOLEAN" {
        return RustType::Bool;
    }
    if !f.values.is_empty() {
        if matches!(
            f.field_type.as_str(),
            "MULTIPLEVALUESTRING" | "MULTIPLESTRINGVALUE" | "MULTIPLECHARVALUE"
        ) {
            return RustType::MultiEnum(f.name.clone());
        }
        return RustType::Enum(f.name.clone());
    }
    match f.field_type.as_str() {
        "INT" => RustType::I64,
        "LENGTH" | "NUMINGROUP" | "SEQNUM" | "TAGNUM" => RustType::U64,
        "DAYOFMONTH" => RustType::U8,
        "FLOAT" | "QTY" | "PRICE" | "PRICEOFFSET" | "AMT" | "PERCENTAGE" => RustType::FixFloat,
        "CHAR" => RustType::Char,
        "UTCTIMESTAMP" => RustType::FixTimestamp,
        _ => RustType::String,
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_struct_items<'a>(
    parent: Node<'a, '_>,
    owner_name: &str,
    parent_required: bool,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'a, '_>>,
    group_name_counts: &HashMap<String, usize>,
    visiting: &mut Vec<&'a str>,
    group_gens: &mut Vec<GroupGen>,
    emitted_groups: &mut HashSet<String>,
) -> Vec<StructItem> {
    let mut raw_items = Vec::new();
    expand_into(
        parent,
        owner_name,
        parent_required,
        fields_by_name,
        fields,
        comp_nodes,
        group_name_counts,
        visiting,
        group_gens,
        emitted_groups,
        &mut raw_items,
    );

    // Deduplicate items sharing the same field/group marker within one struct (some specs like
    // FIX 5.0 repeat a field across expanded components inside a single group), preserving first
    // XML slot order so `WithField` is never implemented twice for the same marker.
    let mut items: Vec<StructItem> = Vec::with_capacity(raw_items.len());
    let mut seen_idx: HashMap<String, usize> = HashMap::with_capacity(raw_items.len());
    for it in raw_items {
        let key = item_marker_name(&it.kind).to_string();
        if let Some(&idx) = seen_idx.get(&key) {
            items[idx].required |= it.required;
        } else {
            seen_idx.insert(key, items.len());
            items.push(it);
        }
    }

    // Wire up auto-length tag references for LENGTH + DATA pairs present in this struct.
    let mut data_to_len_tag: HashMap<String, u32> = HashMap::new();
    for it in &items {
        if let ItemKind::Field {
            field_name, tag, ..
        } = &it.kind
            && let Some(&idx) = fields_by_name.get(field_name)
            && let Some(ref data_name) = fields[idx].associated_data_field
        {
            data_to_len_tag.insert(data_name.clone(), *tag);
        }
    }

    for it in &mut items {
        if let ItemKind::Field {
            field_name,
            auto_len_tag,
            ..
        } = &mut it.kind
            && let Some(&len_tag) = data_to_len_tag.get(field_name)
        {
            *auto_len_tag = Some(len_tag);
        }
    }

    items
}

#[allow(clippy::too_many_arguments)]
fn expand_into<'a>(
    parent: Node<'a, '_>,
    owner_name: &str,
    parent_required: bool,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'a, '_>>,
    group_name_counts: &HashMap<String, usize>,
    visiting: &mut Vec<&'a str>,
    group_gens: &mut Vec<GroupGen>,
    emitted_groups: &mut HashSet<String>,
    out: &mut Vec<StructItem>,
) {
    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "field" => {
                let name = child.attribute("name").expect("field name");
                let f = &fields[fields_by_name[name]];
                out.push(StructItem {
                    required: parent_required && is_required(child),
                    kind: ItemKind::Field {
                        field_name: f.name.clone(),
                        tag: f.tag,
                        rust_type: rust_type_for_field(f),
                        auto_len_tag: None,
                    },
                });
            }
            "group" => {
                let group_name = child.attribute("name").expect("group name");
                let f = &fields[fields_by_name[group_name]];
                let entry_struct =
                    group_entry_struct_name(owner_name, group_name, group_name_counts);

                if emitted_groups.insert(entry_struct.clone()) {
                    let group_items = expand_struct_items(
                        child,
                        &entry_struct,
                        true,
                        fields_by_name,
                        fields,
                        comp_nodes,
                        group_name_counts,
                        visiting,
                        group_gens,
                        emitted_groups,
                    );
                    group_gens.push(GroupGen {
                        struct_name: entry_struct.clone(),
                        items: group_items,
                    });
                }

                out.push(StructItem {
                    required: parent_required && is_required(child),
                    kind: ItemKind::Group {
                        group_name: f.name.clone(),
                        num_tag: f.tag,
                        entry_struct,
                    },
                });
            }
            "component" => {
                let comp_name = child.attribute("name").expect("component name");
                if visiting.contains(&comp_name) {
                    panic!("cyclic component reference detected in XML spec: `{comp_name}`");
                }
                let comp_node = comp_nodes[comp_name];
                let effective_required = parent_required && is_required(child);
                visiting.push(comp_name);
                expand_into(
                    comp_node,
                    comp_name,
                    effective_required,
                    fields_by_name,
                    fields,
                    comp_nodes,
                    group_name_counts,
                    visiting,
                    group_gens,
                    emitted_groups,
                    out,
                );
                visiting.pop();
            }
            _ => {}
        }
    }
}

fn emit_tags_module(
    out: &mut String,
    fields: &[FieldDef],
    display_version: &str,
    spec_path: &str,
) {
    writeln!(
        out,
        "/// All {display_version} tag number constants generated from `{spec_path}`."
    )
    .unwrap();
    writeln!(out, "pub mod tags {{").unwrap();
    for f in fields {
        let const_name = to_screaming_snake(&f.name);
        writeln!(out, "    pub const {const_name}: u32 = {};", f.tag).unwrap();
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_msg_types_module(
    out: &mut String,
    messages: &[MessageGen],
    display_version: &str,
    spec_path: &str,
) {
    writeln!(
        out,
        "/// All {display_version} `MsgType` (tag 35) constants generated from `{spec_path}`."
    )
    .unwrap();
    writeln!(out, "pub mod msg_types {{").unwrap();
    for m in messages {
        let const_name = to_screaming_snake(&m.struct_name);
        writeln!(
            out,
            "    pub const {const_name}: &str = {:?};",
            m.msg_type
        )
        .unwrap();
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_fields_module(out: &mut String, fields: &[FieldDef], display_version: &str) {
    writeln!(
        out,
        "/// Zero-sized {display_version} field marker types used by typestate builders."
    )
    .unwrap();
    writeln!(out, "pub mod markers {{").unwrap();
    for f in fields {
        writeln!(out, "    /// Field marker for FIX tag {} (`{}`).", f.tag, f.name).unwrap();
        writeln!(out, "    #[derive(Debug, Clone, Copy, Default)]").unwrap();
        writeln!(out, "    pub struct {};", f.name).unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    writeln!(
        out,
        "/// Typed {display_version} field tag constants for `.with(TAG, value)` and `.add(GROUP_TAG, entry)`."
    )
    .unwrap();
    writeln!(out, "pub mod fields {{").unwrap();
    for f in fields {
        let const_name = to_screaming_snake(&f.name);
        writeln!(
            out,
            "    pub const {const_name}: super::markers::{} = super::markers::{};",
            f.name, f.name
        )
        .unwrap();
    }
    writeln!(out, "}}\n").unwrap();
}

fn build_unique_variants(values: &[(String, String)]) -> Vec<(String, &str)> {
    let base: Vec<String> = values
        .iter()
        .map(|(_, desc)| to_pascal_variant(desc))
        .collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for name in &base {
        *counts.entry(name.as_str()).or_insert(0) += 1;
    }

    let mut used: HashSet<String> = HashSet::new();
    let mut result = Vec::with_capacity(values.len());
    for ((wire, _), base_name) in values.iter().zip(&base) {
        let mut variant = if counts[base_name.as_str()] > 1 {
            let suffix: String = wire
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();
            if suffix.is_empty() {
                format!("{base_name}Val")
            } else {
                format!("{base_name}{suffix}")
            }
        } else {
            base_name.clone()
        };

        if !used.insert(variant.clone()) {
            let mut n = 2usize;
            while !used.insert(format!("{variant}_{n}")) {
                n += 1;
            }
            variant = format!("{variant}_{n}");
        }
        result.push((variant, wire.as_str()));
    }
    result
}

fn emit_enums_module(
    out: &mut String,
    fields: &[FieldDef],
    display_version: &str,
    spec_path: &str,
) {
    writeln!(
        out,
        "/// Strongly-typed {display_version} field enums generated from `{spec_path}`."
    )
    .unwrap();
    writeln!(out, "pub mod enums {{").unwrap();
    writeln!(out, "    use std::fmt;\n").unwrap();

    for f in fields {
        if f.field_type == "BOOLEAN" || f.values.is_empty() {
            continue;
        }
        let enum_name = &f.name;
        let variants = build_unique_variants(&f.values);

        writeln!(out, "    /// Enum values for FIX tag {} (`{}`).", f.tag, f.name).unwrap();
        writeln!(out, "    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
        writeln!(out, "    pub enum {enum_name} {{").unwrap();
        for (variant, wire) in &variants {
            writeln!(out, "        /// Wire value `{wire}`").unwrap();
            writeln!(out, "        {variant},").unwrap();
        }
        writeln!(out, "    }}\n").unwrap();

        writeln!(out, "    impl {enum_name} {{").unwrap();
        writeln!(out, "        pub fn as_str(self) -> &'static str {{").unwrap();
        writeln!(out, "            match self {{").unwrap();
        for (variant, wire) in &variants {
            writeln!(out, "                Self::{variant} => {wire:?},").unwrap();
        }
        writeln!(out, "            }}").unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(out, "        pub fn from_fix(raw: &str) -> Option<Self> {{").unwrap();
        writeln!(out, "            match raw {{").unwrap();
        for (variant, wire) in &variants {
            writeln!(out, "                {wire:?} => Some(Self::{variant}),").unwrap();
        }
        writeln!(out, "                _ => None,").unwrap();
        writeln!(out, "            }}").unwrap();
        writeln!(out, "        }}").unwrap();
        writeln!(out, "    }}\n").unwrap();

        writeln!(out, "    impl fmt::Display for {enum_name} {{").unwrap();
        writeln!(
            out,
            "        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{"
        )
        .unwrap();
        writeln!(out, "            f.write_str(self.as_str())").unwrap();
        writeln!(out, "        }}").unwrap();
        writeln!(out, "    }}\n").unwrap();
    }

    writeln!(out, "}}\n").unwrap();
}

fn emit_groups_module(
    out: &mut String,
    groups: &[GroupGen],
    display_version: &str,
    spec_path: &str,
) {
    writeln!(
        out,
        "/// Typed repeating group entry builders generated from `{spec_path}`."
    )
    .unwrap();
    writeln!(out, "pub mod groups {{").unwrap();
    for g in groups {
        emit_builder_struct(out, &g.struct_name, None, &g.items, true, display_version);
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_messages_module(
    out: &mut String,
    messages: &[MessageGen],
    display_version: &str,
    spec_path: &str,
) {
    writeln!(
        out,
        "/// Typed {display_version} message builders generated from `{spec_path}`."
    )
    .unwrap();
    writeln!(out, "pub mod messages {{").unwrap();
    for m in messages {
        emit_builder_struct(
            out,
            &m.struct_name,
            Some(&m.msg_type),
            &m.items,
            false,
            display_version,
        );
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_builder_struct(
    out: &mut String,
    struct_name: &str,
    msg_type: Option<&str>,
    items: &[StructItem],
    in_groups_mod: bool,
    display_version: &str,
) {
    let group_prefix = if in_groups_mod { "" } else { "super::groups::" };
    let required_markers: Vec<String> = items
        .iter()
        .filter(|i| i.required)
        .map(|i| item_marker_name(&i.kind).to_string())
        .collect();
    let req_count = required_markers.len();
    let has_required = req_count > 0;

    // 1. Public typestate builder struct backed by compact 24-byte `SparseBuilder`
    //    (defaulting to the completed `Set<...>` state so bare type names like `Logon` or
    //    `Vec<NoMDEntryTypesEntry>` always represent valid messages).
    if let Some(mt) = msg_type {
        writeln!(
            out,
            "    /// Typestate builder for {display_version} `{struct_name}` (`MsgType = {mt:?}`)."
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "    /// Typestate builder for repeating group entry `{struct_name}`."
        )
        .unwrap();
    }

    let state_params: Vec<String> = (0..req_count).map(|i| format!("S{i}")).collect();
    let state_param_list = state_params.join(", ");
    let default_params: String = required_markers
        .iter()
        .enumerate()
        .map(|(i, m)| format!("S{i} = super::Set<super::markers::{m}>"))
        .collect::<Vec<_>>()
        .join(", ");
    let missing_args: String = required_markers
        .iter()
        .map(|m| format!("super::Missing<super::markers::{m}>"))
        .collect::<Vec<_>>()
        .join(", ");
    let set_args: String = required_markers
        .iter()
        .map(|m| format!("super::Set<super::markers::{m}>"))
        .collect::<Vec<_>>()
        .join(", ");

    if has_required {
        writeln!(out, "    #[derive(Debug, Clone)]").unwrap();
        writeln!(out, "    pub struct {struct_name}<{default_params}> {{").unwrap();
        writeln!(out, "        data: crate::builder::SparseBuilder,").unwrap();
        writeln!(
            out,
            "        _state: core::marker::PhantomData<({state_param_list},)>,"
        )
        .unwrap();
        writeln!(out, "    }}\n").unwrap();

        // Constructor starting with all required fields `Missing<...>`.
        writeln!(out, "    impl {struct_name}<{missing_args}> {{").unwrap();
        writeln!(out, "        #[inline]").unwrap();
        writeln!(out, "        pub fn new() -> Self {{").unwrap();
        writeln!(out, "            Self {{").unwrap();
        writeln!(out, "                data: crate::builder::SparseBuilder::new(),").unwrap();
        writeln!(out, "                _state: core::marker::PhantomData,").unwrap();
        writeln!(out, "            }}").unwrap();
        writeln!(out, "        }}").unwrap();
        writeln!(out, "    }}\n").unwrap();

        // Builder combinators available in any state.
        writeln!(
            out,
            "    impl<{state_param_list}> {struct_name}<{state_param_list}> {{"
        )
        .unwrap();
        emit_common_builder_methods(out, display_version);
        writeln!(out, "    }}\n").unwrap();

        // Finalization methods available ONLY when every required field is `Set<...>`.
        writeln!(out, "    impl {struct_name}<{set_args}> {{").unwrap();
        if let Some(mt) = msg_type {
            writeln!(out, "        pub const MSG_TYPE: &'static str = {mt:?};\n").unwrap();
        }
        emit_finalizer_methods(out, msg_type.is_some());
        writeln!(out, "    }}\n").unwrap();
    } else {
        writeln!(out, "    #[derive(Debug, Clone, Default)]").unwrap();
        writeln!(out, "    pub struct {struct_name} {{").unwrap();
        writeln!(out, "        data: crate::builder::SparseBuilder,").unwrap();
        writeln!(out, "    }}\n").unwrap();

        writeln!(out, "    impl {struct_name} {{").unwrap();
        if let Some(mt) = msg_type {
            writeln!(out, "        pub const MSG_TYPE: &'static str = {mt:?};\n").unwrap();
        }
        writeln!(out, "        #[inline]").unwrap();
        writeln!(out, "        pub fn new() -> Self {{").unwrap();
        writeln!(
            out,
            "            Self {{ data: crate::builder::SparseBuilder::new() }}"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();
        emit_common_builder_methods(out, display_version);
        emit_finalizer_methods(out, msg_type.is_some());
        writeln!(out, "    }}\n").unwrap();
    }

    // 2. Emit `WithField` (and `AddGroupEntry` for repeating groups) for every field/group.
    let mut req_idx = 0usize;
    for (slot, it) in items.iter().enumerate() {
        let this_req_idx = if it.required {
            let idx = req_idx;
            req_idx += 1;
            Some(idx)
        } else {
            None
        };

        let marker = item_marker_name(&it.kind);
        let self_ty = if has_required {
            format!("{struct_name}<{state_param_list}>")
        } else {
            struct_name.to_string()
        };
        let (out_ty, return_expr) = match this_req_idx {
            Some(idx) => {
                let next_args: String = (0..req_count)
                    .map(|i| {
                        if i == idx {
                            format!("super::Set<super::markers::{marker}>")
                        } else {
                            format!("S{i}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    format!("{struct_name}<{next_args}>"),
                    format!(
                        "{struct_name} {{ data: self.data, _state: core::marker::PhantomData }}"
                    ),
                )
            }
            None => ("Self".to_string(), "self".to_string()),
        };

        let slot_u16 = u16::try_from(slot)
            .unwrap_or_else(|_| panic!("struct `{struct_name}` exceeds {} items", u16::MAX));
        match &it.kind {
            ItemKind::Field {
                tag,
                rust_type,
                auto_len_tag,
                ..
            } => {
                let auto_len = auto_len_tag.unwrap_or(0);
                let (extra_generic, val_ty, stmt) =
                    setter_trait_sig(rust_type, slot_u16, *tag, auto_len, it.required);
                let impl_generics = format_impl_generics(&state_params, extra_generic.as_deref());
                writeln!(
                    out,
                    "    impl{impl_generics} super::WithField<super::markers::{marker}, {val_ty}> for {self_ty} {{"
                )
                .unwrap();
                writeln!(out, "        type Output = {out_ty};").unwrap();
                writeln!(out, "        #[inline]").unwrap();
                writeln!(
                    out,
                    "        fn with_field(mut self, _: super::markers::{marker}, value: {val_ty}) -> Self::Output {{"
                )
                .unwrap();
                writeln!(out, "            {stmt}").unwrap();
                writeln!(out, "            {return_expr}").unwrap();
                writeln!(out, "        }}").unwrap();
                writeln!(out, "    }}").unwrap();
            }
            ItemKind::Group {
                num_tag,
                entry_struct,
                ..
            } => {
                let full_entry = format!("{group_prefix}{entry_struct}");
                let iter_bound = if it.required {
                    format!("V: super::NonEmptyIter<{full_entry}>")
                } else {
                    format!("V: IntoIterator<Item = {full_entry}>")
                };
                let with_generics = format_impl_generics(&state_params, Some(&iter_bound));
                writeln!(
                    out,
                    "    impl{with_generics} super::WithField<super::markers::{marker}, V> for {self_ty} {{"
                )
                .unwrap();
                writeln!(out, "        type Output = {out_ty};").unwrap();
                writeln!(out, "        #[inline]").unwrap();
                writeln!(
                    out,
                    "        fn with_field(mut self, _: super::markers::{marker}, value: V) -> Self::Output {{"
                )
                .unwrap();
                writeln!(
                    out,
                    "            self.data.set_group({slot_u16}, {num_tag}, value.into_iter().map(|e| e.into_builder()));"
                )
                .unwrap();
                writeln!(out, "            {return_expr}").unwrap();
                writeln!(out, "        }}").unwrap();
                writeln!(out, "    }}").unwrap();

                let add_generics = format_impl_generics(&state_params, None);
                writeln!(
                    out,
                    "    impl{add_generics} super::AddGroupEntry<super::markers::{marker}, {full_entry}> for {self_ty} {{"
                )
                .unwrap();
                writeln!(out, "        type Output = {out_ty};").unwrap();
                writeln!(out, "        #[inline]").unwrap();
                writeln!(
                    out,
                    "        fn add_entry(mut self, _: super::markers::{marker}, entry: {full_entry}) -> Self::Output {{"
                )
                .unwrap();
                writeln!(
                    out,
                    "            self.data.add_group_entry({slot_u16}, {num_tag}, entry.into_builder());"
                )
                .unwrap();
                writeln!(out, "            {return_expr}").unwrap();
                writeln!(out, "        }}").unwrap();
                writeln!(out, "    }}").unwrap();
            }
        }
    }
    writeln!(out).unwrap();
}

fn emit_common_builder_methods(out: &mut String, display_version: &str) {
    writeln!(
        out,
        "        /// Set a typed {display_version} field or repeating group (e.g. `.with(HEART_BT_INT, 30)`)."
    )
    .unwrap();
    writeln!(out, "        #[inline]").unwrap();
    writeln!(
        out,
        "        pub fn with<Tag, Val>(self, tag: Tag, value: Val) -> <Self as super::WithField<Tag, Val>>::Output"
    )
    .unwrap();
    writeln!(out, "        where").unwrap();
    writeln!(out, "            Self: super::WithField<Tag, Val>,").unwrap();
    writeln!(out, "        {{").unwrap();
    writeln!(out, "            super::WithField::with_field(self, tag, value)").unwrap();
    writeln!(out, "        }}\n").unwrap();

    writeln!(
        out,
        "        /// Append a single entry to a {display_version} repeating group (e.g. `.add(NO_PARTY_IDS, entry)`)."
    )
    .unwrap();
    writeln!(out, "        #[inline]").unwrap();
    writeln!(
        out,
        "        pub fn add<Tag, Entry>(self, tag: Tag, entry: Entry) -> <Self as super::AddGroupEntry<Tag, Entry>>::Output"
    )
    .unwrap();
    writeln!(out, "        where").unwrap();
    writeln!(out, "            Self: super::AddGroupEntry<Tag, Entry>,").unwrap();
    writeln!(out, "        {{").unwrap();
    writeln!(out, "            super::AddGroupEntry::add_entry(self, tag, entry)").unwrap();
    writeln!(out, "        }}\n").unwrap();

    writeln!(
        out,
        "        /// Attach a custom or non-standard raw FIX field (e.g. user-defined tags 5000+)."
    )
    .unwrap();
    writeln!(out, "        #[inline]").unwrap();
    writeln!(
        out,
        "        pub fn with_raw_field(mut self, tag: u32, value: impl Into<crate::FieldValue>) -> Self {{"
    )
    .unwrap();
    writeln!(
        out,
        "            self.data.push_raw_field(crate::Field::new(tag, value));"
    )
    .unwrap();
    writeln!(out, "            self").unwrap();
    writeln!(out, "        }}\n").unwrap();
}

fn emit_finalizer_methods(out: &mut String, is_message: bool) {
    let require_xml_order = if is_message { "false" } else { "true" };
    writeln!(
        out,
        "        pub fn write_fields(&self, out: &mut Vec<crate::Field>) {{"
    )
    .unwrap();
    writeln!(
        out,
        "            self.data.write_fields(out, {require_xml_order});"
    )
    .unwrap();
    writeln!(out, "        }}").unwrap();

    if is_message {
        writeln!(out).unwrap();
        writeln!(
            out,
            "        pub fn to_message(&self, auth: &crate::Auth, msg_seq_num: u64) -> crate::Message {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.to_message(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        pub fn into_message(self, auth: &crate::Auth, msg_seq_num: u64) -> crate::Message {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.into_message(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Fallibly encodes directly to wire bytes into `out`, rejecting SOH (`\\x01`) in non-`DATA` fields."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn try_encode_into_bytes(&self, auth: &crate::Auth, msg_seq_num: u64, out: &mut Vec<u8>) -> Result<(), crate::EncodeError> {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.try_encode_into_bytes(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num, out)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Fallibly encodes directly into `out`, rejecting SOH (`\\x01`) in non-`DATA` fields."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn try_encode_into(&self, auth: &crate::Auth, msg_seq_num: u64, out: &mut String) -> Result<(), crate::EncodeError> {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.try_encode_into(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num, out)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Fallibly encodes directly into a `String`, rejecting SOH (`\\x01`) in non-`DATA` fields."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn try_encode(&self, auth: &crate::Auth, msg_seq_num: u64) -> Result<String, crate::EncodeError> {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.try_encode(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Encodes directly to wire bytes into `out` without allocating an intermediate [`crate::Message`]."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn encode_into_bytes(&self, auth: &crate::Auth, msg_seq_num: u64, out: &mut Vec<u8>) {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.encode_into_bytes(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num, out);"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Encodes directly into `out` without allocating an intermediate [`crate::Message`]."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn encode_into(&self, auth: &crate::Auth, msg_seq_num: u64, out: &mut String) {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.encode_into(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num, out);"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        /// Encodes directly into a `String` without allocating an intermediate [`crate::Message`]."
        )
        .unwrap();
        writeln!(
            out,
            "        pub fn encode(&self, auth: &crate::Auth, msg_seq_num: u64) -> String {{"
        )
        .unwrap();
        writeln!(
            out,
            "            self.data.encode(super::BEGIN_STRING, Self::MSG_TYPE, auth, msg_seq_num)"
        )
        .unwrap();
        writeln!(out, "        }}").unwrap();
    } else {
        writeln!(out).unwrap();
        writeln!(out, "        #[inline]").unwrap();
        writeln!(out, "        #[allow(dead_code)]").unwrap();
        writeln!(
            out,
            "        pub(crate) fn into_builder(self) -> crate::builder::SparseBuilder {{"
        )
        .unwrap();
        writeln!(out, "            self.data").unwrap();
        writeln!(out, "        }}").unwrap();
    }
}

fn item_marker_name(kind: &ItemKind) -> &str {
    match kind {
        ItemKind::Field { field_name, .. } => field_name,
        ItemKind::Group { group_name, .. } => group_name,
    }
}

fn format_impl_generics(state_params: &[String], extra: Option<&str>) -> String {
    let mut parts: Vec<&str> = state_params.iter().map(String::as_str).collect();
    if let Some(e) = extra {
        parts.push(e);
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("<{}>", parts.join(", "))
    }
}

fn setter_trait_sig(
    rust_type: &RustType,
    slot: u16,
    tag: u32,
    auto_len: u32,
    required: bool,
) -> (Option<String>, String, String) {
    match rust_type {
        RustType::Bool => (
            None,
            "bool".into(),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::Static(if value {{ \"Y\" }} else {{ \"N\" }}));"
            ),
        ),
        RustType::I64 => (
            None,
            "i64".into(),
            format!("self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value));"),
        ),
        RustType::U64 => (
            None,
            "u64".into(),
            format!("self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value));"),
        ),
        RustType::U8 => (
            None,
            "u8".into(),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::Number(value as u32));"
            ),
        ),
        RustType::Char => (
            None,
            "char".into(),
            format!("self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value));"),
        ),
        RustType::FixFloat => (
            Some("V: Into<crate::FixFloat>".into()),
            "V".into(),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value.into()));"
            ),
        ),
        RustType::FixTimestamp => (
            Some("V: Into<crate::FixTimestamp>".into()),
            "V".into(),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value.into()));"
            ),
        ),
        RustType::String => (
            Some("V: Into<crate::FixStr>".into()),
            "V".into(),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::from(value.into()));"
            ),
        ),
        RustType::Enum(e) => (
            None,
            format!("super::enums::{e}"),
            format!(
                "self.data.set_field({slot}, {tag}, {auto_len}, crate::FieldValue::Static(value.as_str()));"
            ),
        ),
        RustType::MultiEnum(e) => {
            let bound = if required {
                format!("V: super::NonEmptyIter<super::enums::{e}>")
            } else {
                format!("V: IntoIterator<Item = super::enums::{e}>")
            };
            (
                Some(bound),
                "V".into(),
                format!(
                    "self.data.set_multi_enum({slot}, {tag}, value.into_iter().map(|v| v.as_str()));"
                ),
            )
        }
    }
}

fn to_snake_case(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                let is_plural_acronym_s = chars.get(i + 1) == Some(&'s')
                    && !chars.get(i + 2).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower && !is_plural_acronym_s)
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn to_screaming_snake(name: &str) -> String {
    to_snake_case(name).to_ascii_uppercase()
}

fn to_pascal_variant(desc: &str) -> String {
    let mut out = String::new();
    for part in desc.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest.to_ascii_lowercase());
            }
        }
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, 'V');
    }
    out
}

// --- Static Validator Table Generation ---

struct StaticGroupIr {
    num_in_group_tag: u32,
    name: String,
    delimiter_tag: u32,
    allowed_tags: Vec<u32>,
    required_tags: Vec<u32>,
    nested_groups: Vec<StaticGroupIr>,
}

struct StaticSectionIr {
    allowed_tags: Vec<u32>,
    required_tags: Vec<u32>,
    groups: Vec<StaticGroupIr>,
}

#[allow(clippy::too_many_arguments)]
fn emit_static_spec_module(
    out: &mut String,
    begin_string: &str,
    header_node: Node<'_, '_>,
    trailer_node: Node<'_, '_>,
    messages_node: Node<'_, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'_, '_>>,
) {
    let max_tag = fields.iter().map(|f| f.tag as usize).max().unwrap_or(0);
    let bitset_words = (max_tag / 64) + 1;

    let mut group_count_tags: HashSet<u32> = HashSet::new();
    let header_ir = compile_static_section(
        header_node,
        fields_by_name,
        fields,
        comp_nodes,
        &mut group_count_tags,
    );
    let trailer_ir = compile_static_section(
        trailer_node,
        fields_by_name,
        fields,
        comp_nodes,
        &mut group_count_tags,
    );

    let mut msg_irs: Vec<(String, String, StaticSectionIr)> = Vec::new();
    for m in messages_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
    {
        let name = m.attribute("name").expect("message name").to_string();
        let msg_type = m.attribute("msgtype").expect("msgtype").to_string();
        let section = compile_static_section(
            m,
            fields_by_name,
            fields,
            comp_nodes,
            &mut group_count_tags,
        );
        msg_irs.push((name, msg_type, section));
    }

    let header_set: HashSet<u32> = header_ir.allowed_tags.iter().copied().collect();
    let trailer_set: HashSet<u32> = trailer_ir.allowed_tags.iter().copied().collect();
    let begin_prefix = format!("8={begin_string}\x01");

    writeln!(out, "/// Compile-time static validation tables for `FastValidator`.").unwrap();
    writeln!(out, "#[doc(hidden)]").unwrap();
    writeln!(out, "pub mod static_spec {{").unwrap();
    writeln!(out, "    use crate::FieldType;").unwrap();
    writeln!(
        out,
        "    use crate::fast_validator::{{StaticFieldMeta, StaticGroupSpec, StaticMessageSpec, StaticSpec, TagBitset}};"
    )
    .unwrap();
    writeln!(
        out,
        "    use crate::tags::{{BEGIN_STRING as TAG_BEGIN_STRING, BODY_LENGTH, CHECK_SUM, MSG_TYPE}};"
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    pub struct Spec;").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    const BITSET_WORDS: usize = {bitset_words};").unwrap();
    writeln!(out, "    const BEGIN_STRING: &str = {begin_string:?};").unwrap();
    writeln!(out, "    const BEGIN_PREFIX: &[u8] = {begin_prefix:?}.as_bytes();").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "    #[derive(Clone, Copy)]").unwrap();
    writeln!(out, "    pub struct SpecTagBits([u64; BITSET_WORDS]);").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    impl TagBitset for SpecTagBits {{").unwrap();
    writeln!(out, "        const EMPTY: Self = Self([0u64; BITSET_WORDS]);").unwrap();
    writeln!(out, "        const WITH_FRAME_TAGS: Self = {{").unwrap();
    writeln!(out, "            let mut words = [0u64; BITSET_WORDS];").unwrap();
    writeln!(out, "            words[0] = (1u64 << TAG_BEGIN_STRING)").unwrap();
    writeln!(out, "                | (1u64 << BODY_LENGTH)").unwrap();
    writeln!(out, "                | (1u64 << CHECK_SUM)").unwrap();
    writeln!(out, "                | (1u64 << MSG_TYPE);").unwrap();
    writeln!(out, "            Self(words)").unwrap();
    writeln!(out, "        }};").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline(always)]").unwrap();
    writeln!(out, "        fn or_word0(&mut self, mask: u64) {{").unwrap();
    writeln!(out, "            self.0[0] |= mask;").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline(always)]").unwrap();
    writeln!(out, "        fn word0(&self) -> u64 {{").unwrap();
    writeln!(out, "            self.0[0]").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline(always)]").unwrap();
    writeln!(out, "        fn insert(&mut self, tag: u32) -> bool {{").unwrap();
    writeln!(out, "            let word = (tag >> 6) as usize;").unwrap();
    writeln!(out, "            if word >= BITSET_WORDS {{").unwrap();
    writeln!(out, "                return true;").unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(out, "            let mask = 1u64 << (tag & 63);").unwrap();
    writeln!(out, "            let existed = (self.0[word] & mask) != 0;").unwrap();
    writeln!(out, "            self.0[word] |= mask;").unwrap();
    writeln!(out, "            !existed").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline(always)]").unwrap();
    writeln!(out, "        fn contains(&self, tag: u32) -> bool {{").unwrap();
    writeln!(out, "            let word = (tag >> 6) as usize;").unwrap();
    writeln!(
        out,
        "            word < BITSET_WORDS && (self.0[word] & (1u64 << (tag & 63))) != 0"
    )
    .unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}\n").unwrap();

    // Dense 4-byte-per-tag FIELD_META array (fits completely in L1 data cache)
    // plus compact u128 bitmask table for single-ASCII and small-int (0..=127) enums.
    let mut meta_by_tag: Vec<Option<&FieldDef>> = vec![None; max_tag + 1];
    for f in fields {
        meta_by_tag[f.tag as usize] = Some(f);
    }
    let mut enum_masks: Vec<u128> = Vec::new();
    let mut str_enum_fields: Vec<&FieldDef> = Vec::new();

    writeln!(
        out,
        "    static FIELD_META: [StaticFieldMeta; {}] = [",
        max_tag + 1
    )
    .unwrap();
    for slot in &meta_by_tag {
        if let Some(f) = slot {
            let ft_variant = field_type_variant(&f.field_type);
            let mut flags: u8 = 1; // FLAG_KNOWN
            if header_set.contains(&f.tag) {
                flags |= 1 << 1; // FLAG_HEADER
            }
            if trailer_set.contains(&f.tag) {
                flags |= 1 << 2; // FLAG_TRAILER
            }
            if group_count_tags.contains(&f.tag) {
                flags |= 1 << 3; // FLAG_GROUP_COUNT
            }
            let assoc_data: u16 = f
                .associated_data_field
                .as_ref()
                .and_then(|dn| fields_by_name.get(dn))
                .map(|&idx| {
                    u16::try_from(fields[idx].tag).unwrap_or_else(|_| {
                        panic!("DATA field `{}` tag {} exceeds u16::MAX", fields[idx].name, fields[idx].tag)
                    })
                })
                .unwrap_or(0);
            let mut aux: u16 = 0;
            if assoc_data != 0 {
                flags |= 1 << 4; // FLAG_HAS_DATA
                aux = assoc_data;
            }
            if !f.values.is_empty() {
                let all_single_ascii = assoc_data == 0
                    && f.values
                        .iter()
                        .all(|(w, _)| w.len() == 1 && w.as_bytes()[0] < 128);
                let all_small_int = assoc_data == 0
                    && !all_single_ascii
                    && f.values.iter().all(|(w, _)| {
                        (w == "0" || !w.starts_with('0'))
                            && w.parse::<u8>().is_ok_and(|n| n < 128)
                    });

                if all_single_ascii {
                    let mut mask = 0u128;
                    for (w, _) in &f.values {
                        mask |= 1u128 << w.as_bytes()[0];
                    }
                    aux = u16::try_from(enum_masks.len())
                        .expect("ENUM_MASKS index exceeds u16::MAX");
                    enum_masks.push(mask);
                    flags |= 1 << 5; // FLAG_ENUM_CHAR
                } else if all_small_int {
                    let mut mask = 0u128;
                    for (w, _) in &f.values {
                        let n: u8 = w.parse().unwrap();
                        mask |= 1u128 << n;
                    }
                    aux = u16::try_from(enum_masks.len())
                        .expect("ENUM_MASKS index exceeds u16::MAX");
                    enum_masks.push(mask);
                    flags |= 1 << 6; // FLAG_ENUM_INT
                } else {
                    flags |= 1 << 7; // FLAG_ENUM_STR
                    str_enum_fields.push(f);
                }
            }
            writeln!(
                out,
                "        StaticFieldMeta {{ field_type: FieldType::{ft_variant}, flags: {flags}, aux: {aux} }},"
            )
            .unwrap();
        } else {
            writeln!(out, "        StaticFieldMeta::UNKNOWN,").unwrap();
        }
    }
    writeln!(out, "    ];\n").unwrap();

    writeln!(
        out,
        "    static ENUM_MASKS: [u128; {}] = [",
        enum_masks.len()
    )
    .unwrap();
    for mask in &enum_masks {
        writeln!(out, "        {mask:#034x},").unwrap();
    }
    writeln!(out, "    ];\n").unwrap();

    // Fallback byte-match enum validator (only multi-char string enum fields).
    writeln!(out, "    #[inline]").unwrap();
    writeln!(out, "    fn is_valid_str_enum(tag: u32, val: &[u8]) -> bool {{").unwrap();
    writeln!(out, "        match tag {{").unwrap();
    for f in &str_enum_fields {
        write!(out, "            {} => matches!(val, ", f.tag).unwrap();
        for (i, (wire, _)) in f.values.iter().enumerate() {
            if i > 0 {
                write!(out, " | ").unwrap();
            }
            write!(out, "b{wire:?}").unwrap();
        }
        writeln!(out, "),").unwrap();
    }
    writeln!(out, "            _ => true,").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}\n").unwrap();

    // Emit header/trailer static specs.
    let (hdr_req0, hdr_high) = required_word0(&header_ir.required_tags);
    let (trl_req0, trl_high) = required_word0(&trailer_ir.required_tags);
    writeln!(out, "    const HEADER_REQUIRED_WORD0: u64 = {hdr_req0:#018x};").unwrap();
    writeln!(out, "    const HEADER_HAS_HIGH_REQUIRED: bool = {hdr_high};").unwrap();
    writeln!(
        out,
        "    const HEADER_REQUIRED: &[u32] = &{:?};",
        header_ir.required_tags
    )
    .unwrap();
    write!(out, "    static HEADER_GROUPS: &[StaticGroupSpec] = &[").unwrap();
    for g in &header_ir.groups {
        emit_static_group_literal(out, g, bitset_words);
        write!(out, ", ").unwrap();
    }
    writeln!(out, "];").unwrap();

    writeln!(out, "    const TRAILER_REQUIRED_WORD0: u64 = {trl_req0:#018x};").unwrap();
    writeln!(out, "    const TRAILER_HAS_HIGH_REQUIRED: bool = {trl_high};").unwrap();
    writeln!(
        out,
        "    const TRAILER_REQUIRED: &[u32] = &{:?};",
        trailer_ir.required_tags
    )
    .unwrap();
    write!(out, "    static TRAILER_GROUPS: &[StaticGroupSpec] = &[").unwrap();
    for g in &trailer_ir.groups {
        emit_static_group_literal(out, g, bitset_words);
        write!(out, ", ").unwrap();
    }
    writeln!(out, "];\n").unwrap();

    // Emit static message specs.
    let mut ascii_msg_table: [Option<String>; 128] = std::array::from_fn(|_| None);
    let mut multi_byte_msgs: Vec<(String, String)> = Vec::new();

    for (name, msg_type, section) in &msg_irs {
        let const_name = format!("MSG_{}", to_screaming_snake(name));
        let bits = make_bitset(&section.allowed_tags, bitset_words);
        let (req0, has_high) = required_word0(&section.required_tags);
        write!(
            out,
            "    static {const_name}: StaticMessageSpec = StaticMessageSpec {{ name: {name:?}, msg_type: {msg_type:?}, allowed_bits: &{bits:?}, required_word0: {req0:#018x}, has_high_required: {has_high}, required_tags: &{:?}, groups: &[",
            section.required_tags
        )
        .unwrap();
        for g in &section.groups {
            emit_static_group_literal(out, g, bitset_words);
            write!(out, ", ").unwrap();
        }
        writeln!(out, "] }};").unwrap();

        if msg_type.len() == 1 && msg_type.as_bytes()[0] < 128 {
            ascii_msg_table[msg_type.as_bytes()[0] as usize] = Some(const_name);
        } else {
            multi_byte_msgs.push((msg_type.clone(), const_name));
        }
    }
    writeln!(out).unwrap();

    // Direct 128-entry O(1) table for 1-byte ASCII MsgTypes + match for 2-byte MsgTypes.
    writeln!(
        out,
        "    static MSG_BY_ASCII: [Option<&'static StaticMessageSpec>; 128] = ["
    )
    .unwrap();
    for entry in &ascii_msg_table {
        match entry {
            Some(const_name) => writeln!(out, "        Some(&{const_name}),").unwrap(),
            None => writeln!(out, "        None,").unwrap(),
        }
    }
    writeln!(out, "    ];\n").unwrap();

    writeln!(out, "    #[inline(always)]").unwrap();
    writeln!(
        out,
        "    fn lookup_message(msg_type: &[u8]) -> Option<&'static StaticMessageSpec> {{"
    )
    .unwrap();
    writeln!(out, "        if msg_type.len() == 1 {{").unwrap();
    writeln!(out, "            let b = msg_type[0];").unwrap();
    writeln!(
        out,
        "            return if b < 128 {{ MSG_BY_ASCII[b as usize] }} else {{ None }};"
    )
    .unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "        lookup_message_multi(msg_type)").unwrap();
    writeln!(out, "    }}\n").unwrap();

    writeln!(out, "    #[inline]").unwrap();
    writeln!(
        out,
        "    fn lookup_message_multi(msg_type: &[u8]) -> Option<&'static StaticMessageSpec> {{"
    )
    .unwrap();
    writeln!(out, "        match msg_type {{").unwrap();
    for (msg_type, const_name) in &multi_byte_msgs {
        writeln!(out, "            b{msg_type:?} => Some(&{const_name}),").unwrap();
    }
    writeln!(out, "            _ => None,").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}\n").unwrap();

    writeln!(out, "    impl StaticSpec for Spec {{").unwrap();
    writeln!(out, "        type TagBits = SpecTagBits;").unwrap();
    writeln!(out, "        const BEGIN_STRING: &'static str = BEGIN_STRING;").unwrap();
    writeln!(out, "        const BEGIN_PREFIX: &'static [u8] = BEGIN_PREFIX;").unwrap();
    writeln!(out, "        const FIELD_META: &'static [StaticFieldMeta] = &FIELD_META;").unwrap();
    writeln!(out, "        const ENUM_MASKS: &'static [u128] = &ENUM_MASKS;").unwrap();
    writeln!(
        out,
        "        const HEADER_REQUIRED_WORD0: u64 = HEADER_REQUIRED_WORD0;"
    )
    .unwrap();
    writeln!(
        out,
        "        const HEADER_HAS_HIGH_REQUIRED: bool = HEADER_HAS_HIGH_REQUIRED;"
    )
    .unwrap();
    writeln!(out, "        const HEADER_REQUIRED: &'static [u32] = HEADER_REQUIRED;").unwrap();
    writeln!(
        out,
        "        const HEADER_GROUPS: &'static [StaticGroupSpec] = HEADER_GROUPS;"
    )
    .unwrap();
    writeln!(
        out,
        "        const TRAILER_REQUIRED_WORD0: u64 = TRAILER_REQUIRED_WORD0;"
    )
    .unwrap();
    writeln!(
        out,
        "        const TRAILER_HAS_HIGH_REQUIRED: bool = TRAILER_HAS_HIGH_REQUIRED;"
    )
    .unwrap();
    writeln!(
        out,
        "        const TRAILER_REQUIRED: &'static [u32] = TRAILER_REQUIRED;"
    )
    .unwrap();
    writeln!(
        out,
        "        const TRAILER_GROUPS: &'static [StaticGroupSpec] = TRAILER_GROUPS;"
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline(always)]").unwrap();
    writeln!(
        out,
        "        fn lookup_message(msg_type: &[u8]) -> Option<&'static StaticMessageSpec> {{"
    )
    .unwrap();
    writeln!(out, "            lookup_message(msg_type)").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "        #[inline]").unwrap();
    writeln!(out, "        fn is_valid_str_enum(tag: u32, val: &[u8]) -> bool {{").unwrap();
    writeln!(out, "            is_valid_str_enum(tag, val)").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();

    writeln!(out, "}}\n").unwrap();
}

fn required_word0(tags: &[u32]) -> (u64, bool) {
    let mut word0 = 0u64;
    let mut has_high = false;
    for &t in tags {
        if t < 64 {
            word0 |= 1u64 << t;
        } else {
            has_high = true;
        }
    }
    (word0, has_high)
}

fn field_type_variant(raw: &str) -> &'static str {
    match raw {
        "INT" => "Int",
        "LENGTH" => "Length",
        "NUMINGROUP" => "NumInGroup",
        "SEQNUM" => "SeqNum",
        "TAGNUM" => "TagNum",
        "DAYOFMONTH" => "DayOfMonth",
        "FLOAT" => "Float",
        "QTY" => "Qty",
        "PRICE" => "Price",
        "PRICEOFFSET" => "PriceOffset",
        "AMT" => "Amt",
        "PERCENTAGE" => "Percentage",
        "CHAR" => "Char",
        "BOOLEAN" => "Boolean",
        "STRING" => "String",
        "MULTIPLEVALUESTRING" | "MULTIPLESTRINGVALUE" | "MULTIPLECHARVALUE" => {
            "MultipleValueString"
        }
        "COUNTRY" => "Country",
        "CURRENCY" => "Currency",
        "EXCHANGE" => "Exchange",
        "MONTHYEAR" => "MonthYear",
        "UTCTIMESTAMP" | "TZTIMESTAMP" => "UtcTimestamp",
        "UTCTIMEONLY" | "TZTIMEONLY" => "UtcTimeOnly",
        "UTCDATEONLY" | "UTCDATE" => "UtcDateOnly",
        "LOCALMKTDATE" => "LocalMktDate",
        "DATA" | "XMLDATA" => "Data",
        other => panic!("unsupported FIX field type in build.rs: {other}"),
    }
}

fn make_bitset(tags: &[u32], words: usize) -> Vec<u64> {
    let mut bits = vec![0u64; words];
    for &t in tags {
        bits[(t / 64) as usize] |= 1u64 << (t % 64);
    }
    bits
}

fn emit_static_group_literal(out: &mut String, g: &StaticGroupIr, bitset_words: usize) {
    let bits = make_bitset(&g.allowed_tags, bitset_words);
    write!(
        out,
        "StaticGroupSpec {{ num_in_group_tag: {}, name: {:?}, delimiter_tag: {}, allowed_bits: &{:?}, required_tags: &{:?}, nested_groups: &[",
        g.num_in_group_tag, g.name, g.delimiter_tag, bits, g.required_tags
    )
    .unwrap();
    for ng in &g.nested_groups {
        emit_static_group_literal(out, ng, bitset_words);
        write!(out, ", ").unwrap();
    }
    write!(out, "] }}").unwrap();
}

fn compile_static_section<'a>(
    node: Node<'a, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'a, '_>>,
    group_count_tags: &mut HashSet<u32>,
) -> StaticSectionIr {
    let mut allowed = Vec::new();
    let mut required = Vec::new();
    let mut groups = Vec::new();
    let mut first_tag = None;
    let mut visiting = Vec::new();
    expand_static_children(
        node,
        true,
        fields_by_name,
        fields,
        comp_nodes,
        &mut visiting,
        group_count_tags,
        &mut allowed,
        &mut required,
        &mut groups,
        &mut first_tag,
    );
    allowed.sort_unstable();
    allowed.dedup();
    required.sort_unstable();
    required.dedup();
    StaticSectionIr {
        allowed_tags: allowed,
        required_tags: required,
        groups,
    }
}

fn compile_static_group<'a>(
    group_node: Node<'a, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'a, '_>>,
    visiting: &mut Vec<&'a str>,
    group_count_tags: &mut HashSet<u32>,
) -> StaticGroupIr {
    let name = group_node.attribute("name").expect("group name").to_string();
    let num_tag = fields[fields_by_name[&name]].tag;
    group_count_tags.insert(num_tag);

    let mut allowed = Vec::new();
    let mut required = Vec::new();
    let mut nested = Vec::new();
    let mut delimiter = None;
    expand_static_children(
        group_node,
        true,
        fields_by_name,
        fields,
        comp_nodes,
        visiting,
        group_count_tags,
        &mut allowed,
        &mut required,
        &mut nested,
        &mut delimiter,
    );
    allowed.sort_unstable();
    allowed.dedup();
    required.sort_unstable();
    required.dedup();
    StaticGroupIr {
        num_in_group_tag: num_tag,
        name,
        delimiter_tag: delimiter.expect("group delimiter tag"),
        allowed_tags: allowed,
        required_tags: required,
        nested_groups: nested,
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_static_children<'a>(
    parent: Node<'a, '_>,
    parent_required: bool,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'a, '_>>,
    visiting: &mut Vec<&'a str>,
    group_count_tags: &mut HashSet<u32>,
    allowed: &mut Vec<u32>,
    required: &mut Vec<u32>,
    groups: &mut Vec<StaticGroupIr>,
    first_tag: &mut Option<u32>,
) {
    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "field" => {
                let name = child.attribute("name").expect("field name");
                let tag = fields[fields_by_name[name]].tag;
                if first_tag.is_none() {
                    *first_tag = Some(tag);
                }
                allowed.push(tag);
                if parent_required && is_required(child) {
                    required.push(tag);
                }
            }
            "group" => {
                let g = compile_static_group(
                    child,
                    fields_by_name,
                    fields,
                    comp_nodes,
                    visiting,
                    group_count_tags,
                );
                let num_tag = g.num_in_group_tag;
                if first_tag.is_none() {
                    *first_tag = Some(num_tag);
                }
                allowed.push(num_tag);
                if parent_required && is_required(child) {
                    required.push(num_tag);
                }
                if !groups.iter().any(|existing| existing.num_in_group_tag == num_tag) {
                    groups.push(g);
                }
            }
            "component" => {
                let comp_name = child.attribute("name").expect("component name");
                if visiting.contains(&comp_name) {
                    panic!("cyclic component reference detected in XML spec: `{comp_name}`");
                }
                let comp_node = comp_nodes[comp_name];
                let eff_req = parent_required && is_required(child);
                visiting.push(comp_name);
                expand_static_children(
                    comp_node,
                    eff_req,
                    fields_by_name,
                    fields,
                    comp_nodes,
                    visiting,
                    group_count_tags,
                    allowed,
                    required,
                    groups,
                    first_tag,
                );
                visiting.pop();
            }
            _ => {}
        }
    }
}
