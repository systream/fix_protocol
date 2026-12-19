use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::Path;

use roxmltree::{Document, Node};

const SPEC_PATH: &str = "specs/FIX44.xml";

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
        auto_len_for_data: Option<String>,
    },
    Group {
        group_name: String,
        num_tag: u32,
        entry_struct: String,
    },
}

#[derive(Debug, Clone)]
struct StructItem {
    ident: String,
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

fn main() {
    println!("cargo:rerun-if-changed={SPEC_PATH}");
    println!("cargo:rerun-if-changed=build.rs");

    let xml = fs::read_to_string(SPEC_PATH)
        .unwrap_or_else(|e| panic!("failed to read {SPEC_PATH}: {e}"));
    let doc = Document::parse(&xml)
        .unwrap_or_else(|e| panic!("failed to parse {SPEC_PATH}: {e}"));
    let root = doc.root_element();

    let fields_node = find_child(root, "fields");
    let header_node = find_child(root, "header");
    let trailer_node = find_child(root, "trailer");
    let messages_node = find_child(root, "messages");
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
                let desc = v
                    .attribute("description")
                    .unwrap_or(&wire)
                    .to_string();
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
    for m in messages_node.children().filter(|n| n.is_element() && n.tag_name().name() == "message") {
        count_group_defs(m, &mut group_name_counts);
    }
    if let Some(comp_node) = components_node {
        for c in comp_node.children().filter(|n| n.is_element() && n.tag_name().name() == "component") {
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
    for m in messages_node.children().filter(|n| n.is_element() && n.tag_name().name() == "message") {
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

    // 6. Generate Rust source file.
    let mut out = String::with_capacity(512 * 1024);
    writeln!(out, "// @generated by build.rs from {SPEC_PATH}. Do not edit by hand.").unwrap();
    writeln!(out).unwrap();

    emit_tags_module(&mut out, &fields_ordered);
    emit_msg_types_module(&mut out, &message_gens);
    emit_typestate_prelude(&mut out);
    emit_fields_module(&mut out, &fields_ordered);
    emit_enums_module(&mut out, &fields_ordered);
    emit_groups_module(&mut out, &group_gens);
    emit_messages_module(&mut out, &message_gens);
    emit_static_spec_module(
        &mut out,
        root,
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

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let dest = Path::new(&out_dir).join("fix44_generated.rs");
    fs::write(&dest, out).unwrap_or_else(|e| panic!("failed to write {}: {e}", dest.display()));
}

fn find_child<'a, 'input>(parent: Node<'a, 'input>, tag: &str) -> Node<'a, 'input> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .unwrap_or_else(|| panic!("missing <{tag}> in {SPEC_PATH}"))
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
        if f.field_type == "MULTIPLEVALUESTRING" {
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
    let mut items = Vec::new();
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
        &mut items,
    );

    // Wire up auto-length references for optional LENGTH + DATA pairs present in this struct.
    let present_fields: HashSet<String> = items
        .iter()
        .filter_map(|it| match &it.kind {
            ItemKind::Field { field_name, .. } => Some(field_name.clone()),
            _ => None,
        })
        .collect();

    for it in &mut items {
        if !it.required
            && let ItemKind::Field {
                field_name,
                auto_len_for_data,
                ..
            } = &mut it.kind
            && let Some(&idx) = fields_by_name.get(field_name)
            && let Some(ref data_name) = fields[idx].associated_data_field
            && present_fields.contains(data_name)
        {
            *auto_len_for_data = Some(escape_ident(&to_snake_case(data_name)));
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
                let ident = escape_ident(&to_snake_case(&f.name));
                out.push(StructItem {
                    ident,
                    required: parent_required && is_required(child),
                    kind: ItemKind::Field {
                        field_name: f.name.clone(),
                        tag: f.tag,
                        rust_type: rust_type_for_field(f),
                        auto_len_for_data: None,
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

                let ident = escape_ident(&to_snake_case(group_name));
                out.push(StructItem {
                    ident,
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

fn emit_tags_module(out: &mut String, fields: &[FieldDef]) {
    writeln!(out, "/// All FIX 4.4 tag number constants generated from `{SPEC_PATH}`.").unwrap();
    writeln!(out, "pub mod tags {{").unwrap();
    for f in fields {
        let const_name = to_screaming_snake(&f.name);
        writeln!(out, "    pub const {const_name}: u32 = {};", f.tag).unwrap();
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_msg_types_module(out: &mut String, messages: &[MessageGen]) {
    writeln!(out, "/// All FIX 4.4 `MsgType` (tag 35) constants generated from `{SPEC_PATH}`.").unwrap();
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

fn emit_typestate_prelude(out: &mut String) {
    writeln!(
        out,
        "/// Typestate marker indicating that required FIX field `F` has not been set yet."
    )
    .unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, Default)]").unwrap();
    writeln!(out, "pub struct Missing<F>(core::marker::PhantomData<F>);\n").unwrap();

    writeln!(
        out,
        "/// Typestate marker indicating that required FIX field `F` has been set."
    )
    .unwrap();
    writeln!(out, "#[derive(Debug, Clone, Copy, Default)]").unwrap();
    writeln!(out, "pub struct Set<F>(core::marker::PhantomData<F>);\n").unwrap();

    writeln!(
        out,
        "/// Compile-time typed field setter powering `.with(TAG, value)` on FIX 4.4 builders."
    )
    .unwrap();
    writeln!(out, "pub trait WithField<Tag, Val> {{").unwrap();
    writeln!(out, "    type Output;").unwrap();
    writeln!(out, "    fn with_field(self, tag: Tag, value: Val) -> Self::Output;").unwrap();
    writeln!(out, "}}\n").unwrap();

    writeln!(
        out,
        "/// Compile-time typed repeating-group appender powering `.add(GROUP_TAG, entry)` on FIX 4.4 builders."
    )
    .unwrap();
    writeln!(out, "pub trait AddGroupEntry<Tag, Entry> {{").unwrap();
    writeln!(out, "    type Output;").unwrap();
    writeln!(out, "    fn add_entry(self, tag: Tag, entry: Entry) -> Self::Output;").unwrap();
    writeln!(out, "}}\n").unwrap();
}

fn emit_fields_module(out: &mut String, fields: &[FieldDef]) {
    writeln!(
        out,
        "/// Zero-sized FIX 4.4 field marker types used by typestate builders."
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
        "/// Typed FIX 4.4 field tag constants for `.with(TAG, value)` and `.add(GROUP_TAG, entry)`."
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

fn emit_enums_module(out: &mut String, fields: &[FieldDef]) {
    writeln!(out, "/// Strongly-typed FIX 4.4 field enums generated from `{SPEC_PATH}`.").unwrap();
    writeln!(out, "pub mod enums {{").unwrap();
    writeln!(out, "    use std::fmt;\n").unwrap();

    for f in fields {
        if f.field_type == "BOOLEAN" || f.values.is_empty() {
            continue;
        }
        let enum_name = &f.name;
        writeln!(out, "    /// Enum values for FIX tag {} (`{}`).", f.tag, f.name).unwrap();
        writeln!(out, "    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]").unwrap();
        writeln!(out, "    pub enum {enum_name} {{").unwrap();
        for (wire, desc) in &f.values {
            let variant = to_pascal_variant(desc);
            writeln!(out, "        /// Wire value `{wire}`").unwrap();
            writeln!(out, "        {variant},").unwrap();
        }
        writeln!(out, "    }}\n").unwrap();

        writeln!(out, "    impl {enum_name} {{").unwrap();
        writeln!(out, "        pub fn as_str(self) -> &'static str {{").unwrap();
        writeln!(out, "            match self {{").unwrap();
        for (wire, desc) in &f.values {
            let variant = to_pascal_variant(desc);
            writeln!(out, "                Self::{variant} => {wire:?},").unwrap();
        }
        writeln!(out, "            }}").unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(out, "        pub fn from_fix(raw: &str) -> Option<Self> {{").unwrap();
        writeln!(out, "            match raw {{").unwrap();
        for (wire, desc) in &f.values {
            let variant = to_pascal_variant(desc);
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

fn emit_groups_module(out: &mut String, groups: &[GroupGen]) {
    writeln!(out, "/// Typed repeating group entry builders generated from `{SPEC_PATH}`.").unwrap();
    writeln!(out, "pub mod groups {{").unwrap();
    for g in groups {
        emit_builder_struct(out, &g.struct_name, None, &g.items, true);
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_messages_module(out: &mut String, messages: &[MessageGen]) {
    writeln!(out, "/// Typed FIX 4.4 message builders generated from `{SPEC_PATH}`.").unwrap();
    writeln!(out, "pub mod messages {{").unwrap();
    for m in messages {
        emit_builder_struct(out, &m.struct_name, Some(&m.msg_type), &m.items, false);
    }
    writeln!(out, "}}\n").unwrap();
}

fn emit_builder_struct(
    out: &mut String,
    struct_name: &str,
    msg_type: Option<&str>,
    items: &[StructItem],
    in_groups_mod: bool,
) {
    let group_prefix = if in_groups_mod { "" } else { "super::groups::" };
    let data_name = format!("{struct_name}Data");
    let required_markers: Vec<String> = items
        .iter()
        .filter(|i| i.required)
        .map(|i| item_marker_name(&i.kind).to_string())
        .collect();
    let req_count = required_markers.len();
    let has_required = req_count > 0;

    // 1. Private non-generic backing data struct (keeps typestate transitions zero-boilerplate
    //    and avoids monomorphizing `write_fields` / `to_message`).
    writeln!(out, "    #[derive(Debug, Clone, Default)]").unwrap();
    writeln!(out, "    struct {data_name} {{").unwrap();
    for it in items {
        let ty = stored_field_type(&it.kind, group_prefix);
        writeln!(out, "        {}: {ty},", it.ident).unwrap();
    }
    writeln!(out, "        raw_fields: Vec<crate::Field>,").unwrap();
    writeln!(out, "    }}\n").unwrap();

    writeln!(out, "    impl {data_name} {{").unwrap();
    writeln!(
        out,
        "        fn write_fields(&self, out: &mut Vec<crate::Field>) {{"
    )
    .unwrap();
    for it in items {
        emit_write_item(out, it);
    }
    writeln!(out, "            out.extend(self.raw_fields.iter().cloned());").unwrap();
    writeln!(out, "        }}").unwrap();
    if msg_type.is_some() {
        writeln!(out).unwrap();
        writeln!(
            out,
            "        fn to_message(&self, msg_type: &'static str, auth: &crate::Auth, msg_seq_num: u64) -> crate::Message {{"
        )
        .unwrap();
        writeln!(out, "            let mut body = Vec::new();").unwrap();
        writeln!(out, "            self.write_fields(&mut body);").unwrap();
        writeln!(
            out,
            "            crate::Message::from_parts(crate::FixVersion::Fix44, std::borrow::Cow::Borrowed(msg_type), auth.clone(), msg_seq_num, body, None)"
        )
        .unwrap();
        writeln!(out, "        }}").unwrap();
    }
    writeln!(out, "    }}\n").unwrap();

    // 2. Public typestate builder struct (defaulting to the completed `Set<...>` state so bare
    //    type names like `Logon` or `Vec<NoMDEntryTypesEntry>` always represent valid messages).
    if let Some(mt) = msg_type {
        writeln!(
            out,
            "    /// Typestate builder for FIX 4.4 `{struct_name}` (`MsgType = {mt:?}`)."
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
        writeln!(out, "        data: {data_name},").unwrap();
        writeln!(
            out,
            "        _state: core::marker::PhantomData<({state_param_list},)>,"
        )
        .unwrap();
        writeln!(out, "    }}\n").unwrap();

        // Constructor starting with all required fields `Missing<...>`.
        writeln!(out, "    impl {struct_name}<{missing_args}> {{").unwrap();
        writeln!(out, "        pub fn new() -> Self {{").unwrap();
        writeln!(out, "            Self {{").unwrap();
        writeln!(out, "                data: {data_name}::default(),").unwrap();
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
        emit_common_builder_methods(out);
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
        writeln!(out, "        data: {data_name},").unwrap();
        writeln!(out, "    }}\n").unwrap();

        writeln!(out, "    impl {struct_name} {{").unwrap();
        if let Some(mt) = msg_type {
            writeln!(out, "        pub const MSG_TYPE: &'static str = {mt:?};\n").unwrap();
        }
        writeln!(out, "        pub fn new() -> Self {{").unwrap();
        writeln!(out, "            Self {{ data: {data_name}::default() }}").unwrap();
        writeln!(out, "        }}\n").unwrap();
        emit_common_builder_methods(out);
        emit_finalizer_methods(out, msg_type.is_some());
        writeln!(out, "    }}\n").unwrap();
    }

    // 3. Emit `WithField` (and `AddGroupEntry` for repeating groups) for every field/group.
    let mut req_idx = 0usize;
    for it in items {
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
                    format!("{struct_name} {{ data: self.data, _state: core::marker::PhantomData }}"),
                )
            }
            None => ("Self".to_string(), "self".to_string()),
        };

        match &it.kind {
            ItemKind::Field { rust_type, .. } => {
                let (extra_generic, val_ty, assign_expr) = setter_trait_sig(rust_type);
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
                writeln!(out, "            self.data.{} = {assign_expr};", it.ident).unwrap();
                writeln!(out, "            {return_expr}").unwrap();
                writeln!(out, "        }}").unwrap();
                writeln!(out, "    }}").unwrap();
            }
            ItemKind::Group { entry_struct, .. } => {
                let full_entry = format!("{group_prefix}{entry_struct}");
                let iter_bound = format!("V: IntoIterator<Item = {full_entry}>");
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
                    "            self.data.{} = value.into_iter().collect();",
                    it.ident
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
                writeln!(out, "            self.data.{}.push(entry);", it.ident).unwrap();
                writeln!(out, "            {return_expr}").unwrap();
                writeln!(out, "        }}").unwrap();
                writeln!(out, "    }}").unwrap();
            }
        }
    }
    writeln!(out).unwrap();
}

fn emit_common_builder_methods(out: &mut String) {
    writeln!(
        out,
        "        /// Set a typed FIX 4.4 field or repeating group (e.g. `.with(HEART_BT_INT, 30)`)."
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
        "        /// Append a single entry to a FIX 4.4 repeating group (e.g. `.add(NO_PARTY_IDS, entry)`)."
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
    writeln!(
        out,
        "        pub fn with_raw_field(mut self, tag: u32, value: impl Into<crate::FieldValue>) -> Self {{"
    )
    .unwrap();
    writeln!(
        out,
        "            self.data.raw_fields.push(crate::Field::new(tag, value));"
    )
    .unwrap();
    writeln!(out, "            self").unwrap();
    writeln!(out, "        }}\n").unwrap();
}

fn emit_finalizer_methods(out: &mut String, is_message: bool) {
    writeln!(
        out,
        "        pub fn write_fields(&self, out: &mut Vec<crate::Field>) {{"
    )
    .unwrap();
    writeln!(out, "            self.data.write_fields(out);").unwrap();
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
            "            self.data.to_message(Self::MSG_TYPE, auth, msg_seq_num)"
        )
        .unwrap();
        writeln!(out, "        }}\n").unwrap();

        writeln!(
            out,
            "        pub fn into_message(self, auth: &crate::Auth, msg_seq_num: u64) -> crate::Message {{"
        )
        .unwrap();
        writeln!(out, "            self.to_message(auth, msg_seq_num)").unwrap();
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

fn field_value_type(kind: &ItemKind, group_prefix: &str) -> String {
    match kind {
        ItemKind::Field { rust_type, .. } => match rust_type {
            RustType::Bool => "bool".into(),
            RustType::I64 => "i64".into(),
            RustType::U64 => "u64".into(),
            RustType::U8 => "u8".into(),
            RustType::Char => "char".into(),
            RustType::FixFloat => "crate::FixFloat".into(),
            RustType::FixTimestamp => "crate::FixTimestamp".into(),
            RustType::String => "String".into(),
            RustType::Enum(e) => format!("super::enums::{e}"),
            RustType::MultiEnum(e) => format!("Vec<super::enums::{e}>"),
        },
        ItemKind::Group { entry_struct, .. } => format!("Vec<{group_prefix}{entry_struct}>"),
    }
}

fn stored_field_type(kind: &ItemKind, group_prefix: &str) -> String {
    match kind {
        ItemKind::Field {
            rust_type: RustType::MultiEnum(e),
            ..
        } => format!("Vec<super::enums::{e}>"),
        ItemKind::Field { .. } => format!("Option<{}>", field_value_type(kind, group_prefix)),
        ItemKind::Group { entry_struct, .. } => format!("Vec<{group_prefix}{entry_struct}>"),
    }
}

fn setter_trait_sig(rust_type: &RustType) -> (Option<String>, String, String) {
    match rust_type {
        RustType::Bool => (None, "bool".into(), "Some(value)".into()),
        RustType::I64 => (None, "i64".into(), "Some(value)".into()),
        RustType::U64 => (None, "u64".into(), "Some(value)".into()),
        RustType::U8 => (None, "u8".into(), "Some(value)".into()),
        RustType::Char => (None, "char".into(), "Some(value)".into()),
        RustType::FixFloat => (
            Some("V: Into<crate::FixFloat>".into()),
            "V".into(),
            "Some(value.into())".into(),
        ),
        RustType::FixTimestamp => (
            Some("V: Into<crate::FixTimestamp>".into()),
            "V".into(),
            "Some(value.into())".into(),
        ),
        RustType::String => (
            Some("V: Into<String>".into()),
            "V".into(),
            "Some(value.into())".into(),
        ),
        RustType::Enum(e) => (None, format!("super::enums::{e}"), "Some(value)".into()),
        RustType::MultiEnum(e) => (
            Some(format!("V: IntoIterator<Item = super::enums::{e}>")),
            "V".into(),
            "value.into_iter().collect()".into(),
        ),
    }
}

fn emit_write_item(out: &mut String, it: &StructItem) {
    match &it.kind {
        ItemKind::Field {
            tag,
            rust_type,
            auto_len_for_data,
            ..
        } => match rust_type {
            RustType::MultiEnum(_) => {
                writeln!(out, "            if !self.{}.is_empty() {{", it.ident).unwrap();
                writeln!(
                    out,
                    "                let joined = self.{}.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(\" \");",
                    it.ident
                )
                .unwrap();
                writeln!(
                    out,
                    "                out.push(crate::Field::new({tag}, joined));"
                )
                .unwrap();
                writeln!(out, "            }}").unwrap();
            }
            _ => {
                if let Some(data_ident) = auto_len_for_data {
                    writeln!(out, "            if let Some(v) = self.{} {{", it.ident).unwrap();
                    writeln!(
                        out,
                        "                out.push(crate::Field::new({tag}, v.to_string()));"
                    )
                    .unwrap();
                    writeln!(
                        out,
                        "            }} else if let Some(ref data) = self.{data_ident} {{"
                    )
                    .unwrap();
                    writeln!(
                        out,
                        "                out.push(crate::Field::new({tag}, data.len().to_string()));"
                    )
                    .unwrap();
                    writeln!(out, "            }}").unwrap();
                } else {
                    let val_expr = match rust_type {
                        RustType::Bool => "if *v { \"Y\" } else { \"N\" }",
                        RustType::I64 | RustType::U64 | RustType::U8 | RustType::Char => {
                            "v.to_string()"
                        }
                        RustType::FixFloat
                        | RustType::FixTimestamp
                        | RustType::String
                        | RustType::Enum(_) => "v.as_str()",
                        RustType::MultiEnum(_) => unreachable!(),
                    };
                    writeln!(out, "            if let Some(ref v) = self.{} {{", it.ident).unwrap();
                    writeln!(
                        out,
                        "                out.push(crate::Field::new({tag}, {val_expr}));"
                    )
                    .unwrap();
                    writeln!(out, "            }}").unwrap();
                }
            }
        },
        ItemKind::Group { num_tag, .. } => {
            writeln!(out, "            if !self.{}.is_empty() {{", it.ident).unwrap();
            writeln!(
                out,
                "                out.push(crate::Field::new({num_tag}, self.{}.len().to_string()));",
                it.ident
            )
            .unwrap();
            writeln!(out, "                for entry in &self.{} {{", it.ident).unwrap();
            writeln!(out, "                    entry.write_fields(out);").unwrap();
            writeln!(out, "                }}").unwrap();
            writeln!(out, "            }}").unwrap();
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

fn escape_ident(s: &str) -> String {
    match s {
        "as" | "break" | "const" | "continue" | "crate" | "else" | "enum" | "extern" | "false"
        | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "match" | "mod" | "move"
        | "mut" | "pub" | "ref" | "return" | "self" | "Self" | "static" | "struct" | "super"
        | "trait" | "true" | "type" | "unsafe" | "use" | "where" | "while" | "async" | "await"
        | "dyn" | "abstract" | "become" | "box" | "do" | "final" | "macro" | "override"
        | "priv" | "typeof" | "unsized" | "virtual" | "yield" | "try" | "gen" => {
            format!("r#{s}")
        }
        _ => s.to_string(),
    }
}

// --- Static FIX 4.4 Validator Table Generation ---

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
    root: Node<'_, '_>,
    header_node: Node<'_, '_>,
    trailer_node: Node<'_, '_>,
    messages_node: Node<'_, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'_, '_>>,
) {
    let fix_type = root.attribute("type").unwrap_or("FIX");
    let major = root.attribute("major").unwrap_or("4");
    let minor = root.attribute("minor").unwrap_or("4");
    let begin_string = format!("{fix_type}.{major}.{minor}");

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
    writeln!(out, "pub(crate) mod static_spec {{").unwrap();
    writeln!(out, "    use crate::FieldType;").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    pub(crate) const BEGIN_STRING: &str = {begin_string:?};").unwrap();
    writeln!(out, "    pub(crate) const BEGIN_PREFIX: &[u8] = {begin_prefix:?}.as_bytes();").unwrap();
    writeln!(out, "    pub(crate) const BITSET_WORDS: usize = {bitset_words};").unwrap();
    writeln!(out, "    pub(crate) const FLAG_KNOWN: u8 = 1 << 0;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_HEADER: u8 = 1 << 1;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_TRAILER: u8 = 1 << 2;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_GROUP_COUNT: u8 = 1 << 3;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_HAS_DATA: u8 = 1 << 4;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_ENUM_CHAR: u8 = 1 << 5;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_ENUM_INT: u8 = 1 << 6;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_ENUM_STR: u8 = 1 << 7;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_ENUM_ANY: u8 = FLAG_ENUM_CHAR | FLAG_ENUM_INT | FLAG_ENUM_STR;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_SPECIAL: u8 = FLAG_GROUP_COUNT | FLAG_HAS_DATA;").unwrap();
    writeln!(out, "    pub(crate) const FLAG_HEADER_OR_TRAILER: u8 = FLAG_HEADER | FLAG_TRAILER;").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "    #[derive(Debug, Clone, Copy)]").unwrap();
    writeln!(out, "    pub(crate) struct StaticFieldMeta {{").unwrap();
    writeln!(out, "        pub field_type: FieldType,").unwrap();
    writeln!(out, "        pub flags: u8,").unwrap();
    writeln!(out, "        pub aux: u16,").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "    impl StaticFieldMeta {{").unwrap();
    writeln!(out, "        pub(crate) const UNKNOWN: Self = Self {{ field_type: FieldType::String, flags: 0, aux: 0 }};").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_known(self) -> bool {{ (self.flags & FLAG_KNOWN) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_header(self) -> bool {{ (self.flags & FLAG_HEADER) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_header_or_trailer(self) -> bool {{ (self.flags & FLAG_HEADER_OR_TRAILER) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_group_count(self) -> bool {{ (self.flags & FLAG_GROUP_COUNT) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn has_data(self) -> bool {{ (self.flags & FLAG_HAS_DATA) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_special(self) -> bool {{ (self.flags & FLAG_SPECIAL) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn has_enum(self) -> bool {{ (self.flags & FLAG_ENUM_ANY) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_enum_char(self) -> bool {{ (self.flags & FLAG_ENUM_CHAR) != 0 }}").unwrap();
    writeln!(out, "        #[inline(always)] pub(crate) const fn is_enum_int(self) -> bool {{ (self.flags & FLAG_ENUM_INT) != 0 }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out).unwrap();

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
        "    pub(crate) static FIELD_META: [StaticFieldMeta; {}] = [",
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
                .map(|&idx| fields[idx].tag as u16)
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
                    aux = enum_masks.len() as u16;
                    enum_masks.push(mask);
                    flags |= 1 << 5; // FLAG_ENUM_CHAR
                } else if all_small_int {
                    let mut mask = 0u128;
                    for (w, _) in &f.values {
                        let n: u8 = w.parse().unwrap();
                        mask |= 1u128 << n;
                    }
                    aux = enum_masks.len() as u16;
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
        "    pub(crate) static ENUM_MASKS: [u128; {}] = [",
        enum_masks.len()
    )
    .unwrap();
    for mask in &enum_masks {
        writeln!(out, "        {mask:#034x},").unwrap();
    }
    writeln!(out, "    ];\n").unwrap();

    // Fallback byte-match enum validator (only ~9 multi-char string enum fields).
    writeln!(out, "    #[inline]").unwrap();
    writeln!(out, "    pub(crate) fn is_valid_str_enum(tag: u32, val: &[u8]) -> bool {{").unwrap();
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

    // Static group & message schema structs.
    writeln!(out, "    pub(crate) struct StaticGroupSpec {{").unwrap();
    writeln!(out, "        pub num_in_group_tag: u32,").unwrap();
    writeln!(out, "        pub name: &'static str,").unwrap();
    writeln!(out, "        pub delimiter_tag: u32,").unwrap();
    writeln!(out, "        pub allowed_bits: [u64; BITSET_WORDS],").unwrap();
    writeln!(out, "        pub required_tags: &'static [u32],").unwrap();
    writeln!(out, "        pub nested_groups: &'static [StaticGroupSpec],").unwrap();
    writeln!(out, "    }}\n").unwrap();

    writeln!(out, "    pub(crate) struct StaticMessageSpec {{").unwrap();
    writeln!(out, "        pub name: &'static str,").unwrap();
    writeln!(out, "        pub msg_type: &'static str,").unwrap();
    writeln!(out, "        pub allowed_bits: [u64; BITSET_WORDS],").unwrap();
    writeln!(out, "        pub required_word0: u64,").unwrap();
    writeln!(out, "        pub has_high_required: bool,").unwrap();
    writeln!(out, "        pub required_tags: &'static [u32],").unwrap();
    writeln!(out, "        pub groups: &'static [StaticGroupSpec],").unwrap();
    writeln!(out, "    }}\n").unwrap();

    // Emit header/trailer static specs.
    let (hdr_req0, hdr_high) = required_word0(&header_ir.required_tags);
    let (trl_req0, trl_high) = required_word0(&trailer_ir.required_tags);
    writeln!(out, "    pub(crate) const HEADER_REQUIRED_WORD0: u64 = {hdr_req0:#018x};").unwrap();
    writeln!(out, "    pub(crate) const HEADER_HAS_HIGH_REQUIRED: bool = {hdr_high};").unwrap();
    writeln!(
        out,
        "    pub(crate) const HEADER_REQUIRED: &[u32] = &{:?};",
        header_ir.required_tags
    )
    .unwrap();
    write!(out, "    pub(crate) static HEADER_GROUPS: &[StaticGroupSpec] = &[").unwrap();
    for g in &header_ir.groups {
        emit_static_group_literal(out, g, bitset_words);
        write!(out, ", ").unwrap();
    }
    writeln!(out, "];").unwrap();

    writeln!(out, "    pub(crate) const TRAILER_REQUIRED_WORD0: u64 = {trl_req0:#018x};").unwrap();
    writeln!(out, "    pub(crate) const TRAILER_HAS_HIGH_REQUIRED: bool = {trl_high};").unwrap();
    writeln!(
        out,
        "    pub(crate) const TRAILER_REQUIRED: &[u32] = &{:?};",
        trailer_ir.required_tags
    )
    .unwrap();
    write!(out, "    pub(crate) static TRAILER_GROUPS: &[StaticGroupSpec] = &[").unwrap();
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
            "    static {const_name}: StaticMessageSpec = StaticMessageSpec {{ name: {name:?}, msg_type: {msg_type:?}, allowed_bits: {bits:?}, required_word0: {req0:#018x}, has_high_required: {has_high}, required_tags: &{:?}, groups: &[",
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
        "    pub(crate) fn lookup_message(msg_type: &[u8]) -> Option<&'static StaticMessageSpec> {{"
    )
    .unwrap();
    writeln!(out, "        if msg_type.len() == 1 {{").unwrap();
    writeln!(out, "            let b = msg_type[0];").unwrap();
    writeln!(out, "            return if b < 128 {{ MSG_BY_ASCII[b as usize] }} else {{ None }};").unwrap();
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
        "StaticGroupSpec {{ num_in_group_tag: {}, name: {:?}, delimiter_tag: {}, allowed_bits: {:?}, required_tags: &{:?}, nested_groups: &[",
        g.num_in_group_tag, g.name, g.delimiter_tag, bits, g.required_tags
    )
    .unwrap();
    for ng in &g.nested_groups {
        emit_static_group_literal(out, ng, bitset_words);
        write!(out, ", ").unwrap();
    }
    write!(out, "] }}").unwrap();
}

fn compile_static_section(
    node: Node<'_, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'_, '_>>,
    group_count_tags: &mut HashSet<u32>,
) -> StaticSectionIr {
    let mut allowed = Vec::new();
    let mut required = Vec::new();
    let mut groups = Vec::new();
    let mut first_tag = None;
    expand_static_children(
        node,
        true,
        fields_by_name,
        fields,
        comp_nodes,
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

fn compile_static_group(
    group_node: Node<'_, '_>,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'_, '_>>,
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
fn expand_static_children(
    parent: Node<'_, '_>,
    parent_required: bool,
    fields_by_name: &HashMap<String, usize>,
    fields: &[FieldDef],
    comp_nodes: &HashMap<&str, Node<'_, '_>>,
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
                let comp_node = comp_nodes[comp_name];
                let eff_req = parent_required && is_required(child);
                expand_static_children(
                    comp_node,
                    eff_req,
                    fields_by_name,
                    fields,
                    comp_nodes,
                    group_count_tags,
                    allowed,
                    required,
                    groups,
                    first_tag,
                );
            }
            _ => {}
        }
    }
}
