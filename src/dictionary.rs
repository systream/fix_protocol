use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;

use roxmltree::{Document, Node};

use crate::FixVersion;

const DENSE_FIELD_LIMIT: usize = 2048;
const BITSET_WORDS: usize = 16; // 16 * 64 = 1024 tags covered in O(1) bitset
const BITSET_LIMIT: u32 = (BITSET_WORDS * 64) as u32;

/// Errors returned while loading or parsing a QuickFIX XML specification.
#[derive(Debug)]
pub enum SpecError {
    Io(std::io::Error),
    Xml(roxmltree::Error),
    InvalidFormat(String),
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpecError::Io(e) => write!(f, "failed to read FIX spec file: {e}"),
            SpecError::Xml(e) => write!(f, "failed to parse FIX spec XML: {e}"),
            SpecError::InvalidFormat(msg) => write!(f, "invalid QuickFIX XML spec: {msg}"),
        }
    }
}

impl std::error::Error for SpecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SpecError::Io(e) => Some(e),
            SpecError::Xml(e) => Some(e),
            SpecError::InvalidFormat(_) => None,
        }
    }
}

impl From<std::io::Error> for SpecError {
    fn from(err: std::io::Error) -> Self {
        SpecError::Io(err)
    }
}

impl From<roxmltree::Error> for SpecError {
    fn from(err: roxmltree::Error) -> Self {
        SpecError::Xml(err)
    }
}

/// Compact O(1) tag membership set backed by a 1024-bit inline bitset plus sorted overflow.
#[derive(Debug, Clone, Default)]
pub(crate) struct TagSet {
    bits: [u64; BITSET_WORDS],
    extra: Vec<u32>,
}

impl TagSet {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn insert(&mut self, tag: u32) -> bool {
        if tag < BITSET_LIMIT {
            let word = (tag / 64) as usize;
            let mask = 1u64 << (tag % 64);
            let existed = (self.bits[word] & mask) != 0;
            self.bits[word] |= mask;
            !existed
        } else {
            match self.extra.binary_search(&tag) {
                Ok(_) => false,
                Err(idx) => {
                    self.extra.insert(idx, tag);
                    true
                }
            }
        }
    }

    #[inline]
    pub fn contains(&self, tag: u32) -> bool {
        if tag < BITSET_LIMIT {
            let word = (tag / 64) as usize;
            let mask = 1u64 << (tag % 64);
            (self.bits[word] & mask) != 0
        } else {
            self.extra.binary_search(&tag).is_ok()
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.bits = [0; BITSET_WORDS];
        self.extra.clear();
    }
}

/// Supported QuickFIX field datatypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    Int,
    Length,
    NumInGroup,
    SeqNum,
    TagNum,
    DayOfMonth,
    Float,
    Qty,
    Price,
    PriceOffset,
    Amt,
    Percentage,
    Char,
    Boolean,
    String,
    MultipleValueString,
    Country,
    Currency,
    Exchange,
    MonthYear,
    UtcTimestamp,
    UtcTimeOnly,
    UtcDateOnly,
    LocalMktDate,
    Data,
}

impl FieldType {
    pub fn parse(raw: &str) -> Result<Self, SpecError> {
        match raw.to_ascii_uppercase().as_str() {
            "INT" => Ok(FieldType::Int),
            "LENGTH" => Ok(FieldType::Length),
            "NUMINGROUP" => Ok(FieldType::NumInGroup),
            "SEQNUM" => Ok(FieldType::SeqNum),
            "TAGNUM" => Ok(FieldType::TagNum),
            "DAYOFMONTH" => Ok(FieldType::DayOfMonth),
            "FLOAT" => Ok(FieldType::Float),
            "QTY" => Ok(FieldType::Qty),
            "PRICE" => Ok(FieldType::Price),
            "PRICEOFFSET" => Ok(FieldType::PriceOffset),
            "AMT" => Ok(FieldType::Amt),
            "PERCENTAGE" => Ok(FieldType::Percentage),
            "CHAR" => Ok(FieldType::Char),
            "BOOLEAN" => Ok(FieldType::Boolean),
            "STRING" => Ok(FieldType::String),
            "MULTIPLEVALUESTRING" | "MULTIPLESTRINGVALUE" | "MULTIPLECHARVALUE" => {
                Ok(FieldType::MultipleValueString)
            }
            "COUNTRY" => Ok(FieldType::Country),
            "CURRENCY" => Ok(FieldType::Currency),
            "EXCHANGE" => Ok(FieldType::Exchange),
            "MONTHYEAR" => Ok(FieldType::MonthYear),
            "UTCTIMESTAMP" | "TZTIMESTAMP" => Ok(FieldType::UtcTimestamp),
            "UTCTIMEONLY" | "TZTIMEONLY" => Ok(FieldType::UtcTimeOnly),
            "UTCDATEONLY" | "UTCDATE" => Ok(FieldType::UtcDateOnly),
            "LOCALMKTDATE" => Ok(FieldType::LocalMktDate),
            "DATA" | "XMLDATA" => Ok(FieldType::Data),
            other => Err(SpecError::InvalidFormat(format!(
                "unsupported field type: {other}"
            ))),
        }
    }

    pub(crate) fn is_multiple_value(self) -> bool {
        matches!(self, FieldType::MultipleValueString)
    }
}

impl fmt::Display for FieldType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            FieldType::Int => "INT",
            FieldType::Length => "LENGTH",
            FieldType::NumInGroup => "NUMINGROUP",
            FieldType::SeqNum => "SEQNUM",
            FieldType::TagNum => "TAGNUM",
            FieldType::DayOfMonth => "DAYOFMONTH",
            FieldType::Float => "FLOAT",
            FieldType::Qty => "QTY",
            FieldType::Price => "PRICE",
            FieldType::PriceOffset => "PRICEOFFSET",
            FieldType::Amt => "AMT",
            FieldType::Percentage => "PERCENTAGE",
            FieldType::Char => "CHAR",
            FieldType::Boolean => "BOOLEAN",
            FieldType::String => "STRING",
            FieldType::MultipleValueString => "MULTIPLEVALUESTRING",
            FieldType::Country => "COUNTRY",
            FieldType::Currency => "CURRENCY",
            FieldType::Exchange => "EXCHANGE",
            FieldType::MonthYear => "MONTHYEAR",
            FieldType::UtcTimestamp => "UTCTIMESTAMP",
            FieldType::UtcTimeOnly => "UTCTIMEONLY",
            FieldType::UtcDateOnly => "UTCDATEONLY",
            FieldType::LocalMktDate => "LOCALMKTDATE",
            FieldType::Data => "DATA",
        };
        f.write_str(name)
    }
}

/// Metadata for a single FIX tag defined in the `<fields>` section.
#[derive(Debug, Clone)]
pub struct FieldSpec {
    tag: u32,
    name: String,
    field_type: FieldType,
    allowed_values: Vec<String>,
    associated_data_tag: Option<u32>,
}

impl FieldSpec {
    pub fn tag(&self) -> u32 {
        self.tag
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn field_type(&self) -> FieldType {
        self.field_type
    }

    pub fn allowed_values(&self) -> &[String] {
        &self.allowed_values
    }

    pub fn has_enum_values(&self) -> bool {
        !self.allowed_values.is_empty()
    }

    #[inline]
    pub fn is_allowed_value(&self, value: &str) -> bool {
        if self.allowed_values.is_empty() {
            return true;
        }
        self.allowed_values
            .binary_search_by(|v| v.as_str().cmp(value))
            .is_ok()
    }

    pub fn associated_data_tag(&self) -> Option<u32> {
        self.associated_data_tag
    }
}

/// Compiled schema for a repeating group.
#[derive(Debug, Clone)]
pub struct GroupSpec {
    num_in_group_tag: u32,
    name: String,
    delimiter_tag: u32,
    allowed_tags: TagSet,
    required_tags: Vec<u32>,
    nested_groups: Vec<GroupSpec>,
}

impl GroupSpec {
    pub fn num_in_group_tag(&self) -> u32 {
        self.num_in_group_tag
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn delimiter_tag(&self) -> u32 {
        self.delimiter_tag
    }

    #[inline]
    pub fn allows_tag(&self, tag: u32) -> bool {
        self.allowed_tags.contains(tag)
    }

    pub fn required_tags(&self) -> &[u32] {
        &self.required_tags
    }

    pub fn nested_groups(&self) -> &[GroupSpec] {
        &self.nested_groups
    }

    #[inline]
    pub fn find_nested_group(&self, tag: u32) -> Option<&GroupSpec> {
        self.nested_groups.iter().find(|g| g.num_in_group_tag == tag)
    }
}

/// Compiled schema for a message section (header, body, or trailer).
#[derive(Debug, Clone, Default)]
pub struct SectionSpec {
    allowed_tags: TagSet,
    required_tags: Vec<u32>,
    groups: Vec<GroupSpec>,
}

impl SectionSpec {
    #[inline]
    pub fn allows_tag(&self, tag: u32) -> bool {
        self.allowed_tags.contains(tag)
    }

    pub fn required_tags(&self) -> &[u32] {
        &self.required_tags
    }

    pub fn groups(&self) -> &[GroupSpec] {
        &self.groups
    }

    #[inline]
    pub fn find_group(&self, tag: u32) -> Option<&GroupSpec> {
        self.groups.iter().find(|g| g.num_in_group_tag == tag)
    }
}

/// Compiled schema for a single FIX message type.
#[derive(Debug, Clone)]
pub struct MessageSpec {
    name: String,
    msg_type: String,
    msg_cat: String,
    body: SectionSpec,
}

impl MessageSpec {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn msg_type(&self) -> &str {
        &self.msg_type
    }

    pub fn msg_cat(&self) -> &str {
        &self.msg_cat
    }

    pub fn body(&self) -> &SectionSpec {
        &self.body
    }
}

/// Compiled QuickFIX XML dictionary optimized for fast, low-overhead runtime validation.
#[derive(Debug, Clone)]
pub struct Dictionary {
    version: FixVersion,
    fields_dense: Vec<Option<FieldSpec>>,
    fields_sparse: HashMap<u32, FieldSpec>,
    name_to_tag: HashMap<String, u32>,
    header: SectionSpec,
    trailer: SectionSpec,
    messages: HashMap<String, MessageSpec>,
}

impl Dictionary {
    /// Load and compile a QuickFIX XML specification from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SpecError> {
        let content = fs::read_to_string(path)?;
        Self::from_xml(&content)
    }

    /// Parse and compile a QuickFIX XML specification from an XML string.
    pub fn from_xml(xml: &str) -> Result<Self, SpecError> {
        let doc = Document::parse(xml)?;
        let root = doc.root_element();
        if root.tag_name().name() != "fix" {
            return Err(SpecError::InvalidFormat(format!(
                "expected root <fix> element, found <{}>",
                root.tag_name().name()
            )));
        }

        let fix_type = root.attribute("type").unwrap_or("FIX");
        let major = required_attr(root, "major")?;
        let minor = required_attr(root, "minor")?;
        let begin_string = format!("{fix_type}.{major}.{minor}");
        let version = FixVersion::from_begin_string(&begin_string);

        let fields_node = find_child(root, "fields")?;
        let header_node = find_child(root, "header")?;
        let trailer_node = find_child(root, "trailer")?;
        let messages_node = find_child(root, "messages")?;
        let components_node = root
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "components");

        // 1. Parse all `<fields>` definitions.
        let mut parsed_fields: HashMap<u32, FieldSpec> = HashMap::new();
        let mut name_to_tag: HashMap<String, u32> = HashMap::new();
        let mut max_dense_tag: usize = 0;

        for child in fields_node.children().filter(|n| n.is_element()) {
            if child.tag_name().name() != "field" {
                continue;
            }
            let num_str = required_attr(child, "number")?;
            let tag: u32 = num_str.parse().map_err(|_| {
                SpecError::InvalidFormat(format!("invalid field number: {num_str}"))
            })?;
            if tag == 0 {
                return Err(SpecError::InvalidFormat(
                    "field number must be greater than 0".into(),
                ));
            }
            let name = required_attr(child, "name")?.to_string();
            let type_str = required_attr(child, "type")?;
            let field_type = FieldType::parse(type_str)?;

            let mut allowed_values = Vec::new();
            for val_node in child.children().filter(|n| n.is_element()) {
                if val_node.tag_name().name() == "value" {
                    let enum_val = required_attr(val_node, "enum")?;
                    allowed_values.push(enum_val.to_string());
                }
            }
            allowed_values.sort();
            allowed_values.dedup();

            if (tag as usize) < DENSE_FIELD_LIMIT {
                max_dense_tag = max_dense_tag.max(tag as usize);
            }

            name_to_tag.insert(name.clone(), tag);
            parsed_fields.insert(
                tag,
                FieldSpec {
                    tag,
                    name,
                    field_type,
                    allowed_values,
                    associated_data_tag: None,
                },
            );
        }

        // 2. Detect LENGTH -> DATA field pairs by scanning adjacent `<field>` siblings.
        let mut length_to_data: HashMap<u32, u32> = HashMap::new();
        collect_length_data_pairs(header_node, &name_to_tag, &parsed_fields, &mut length_to_data);
        collect_length_data_pairs(trailer_node, &name_to_tag, &parsed_fields, &mut length_to_data);
        collect_length_data_pairs(messages_node, &name_to_tag, &parsed_fields, &mut length_to_data);
        if let Some(comp_node) = components_node {
            collect_length_data_pairs(comp_node, &name_to_tag, &parsed_fields, &mut length_to_data);
        }
        for (len_tag, data_tag) in length_to_data {
            if let Some(spec) = parsed_fields.get_mut(&len_tag) {
                spec.associated_data_tag = Some(data_tag);
            }
        }

        // 3. Index `<component>` nodes by name for recursive expansion.
        let mut component_nodes: HashMap<&str, Node<'_, '_>> = HashMap::new();
        if let Some(comp_node) = components_node {
            for child in comp_node.children().filter(|n| n.is_element()) {
                if child.tag_name().name() == "component" {
                    let name = required_attr(child, "name")?;
                    component_nodes.insert(name, child);
                }
            }
        }

        // 4. Compile header, trailer, and all messages.
        let mut visiting = Vec::new();
        let header = compile_section(header_node, &name_to_tag, &component_nodes, &mut visiting)?;
        let trailer = compile_section(trailer_node, &name_to_tag, &component_nodes, &mut visiting)?;

        let mut messages = HashMap::new();
        for msg_node in messages_node.children().filter(|n| n.is_element()) {
            if msg_node.tag_name().name() != "message" {
                continue;
            }
            let name = required_attr(msg_node, "name")?.to_string();
            let msg_type = required_attr(msg_node, "msgtype")?.to_string();
            let msg_cat = msg_node.attribute("msgcat").unwrap_or("").to_string();
            let body = compile_section(msg_node, &name_to_tag, &component_nodes, &mut visiting)?;
            messages.insert(
                msg_type.clone(),
                MessageSpec {
                    name,
                    msg_type,
                    msg_cat,
                    body,
                },
            );
        }

        // 5. Move parsed fields into dense O(1) array + sparse fallback map.
        let mut fields_dense: Vec<Option<FieldSpec>> = vec![None; max_dense_tag + 1];
        let mut fields_sparse: HashMap<u32, FieldSpec> = HashMap::new();
        for (tag, spec) in parsed_fields {
            if (tag as usize) < fields_dense.len() {
                fields_dense[tag as usize] = Some(spec);
            } else {
                fields_sparse.insert(tag, spec);
            }
        }

        Ok(Self {
            version,
            fields_dense,
            fields_sparse,
            name_to_tag,
            header,
            trailer,
            messages,
        })
    }

    pub fn version(&self) -> &FixVersion {
        &self.version
    }

    pub fn begin_string(&self) -> &str {
        self.version.as_str()
    }

    #[inline]
    pub fn field(&self, tag: u32) -> Option<&FieldSpec> {
        let idx = tag as usize;
        if idx < self.fields_dense.len() {
            self.fields_dense[idx].as_ref()
        } else {
            self.fields_sparse.get(&tag)
        }
    }

    pub fn field_by_name(&self, name: &str) -> Option<&FieldSpec> {
        self.name_to_tag.get(name).and_then(|&tag| self.field(tag))
    }

    pub fn tag_by_name(&self, name: &str) -> Option<u32> {
        self.name_to_tag.get(name).copied()
    }

    #[inline]
    pub fn message(&self, msg_type: &str) -> Option<&MessageSpec> {
        self.messages.get(msg_type)
    }

    pub fn header(&self) -> &SectionSpec {
        &self.header
    }

    pub fn trailer(&self) -> &SectionSpec {
        &self.trailer
    }

    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    pub fn field_count(&self) -> usize {
        self.name_to_tag.len()
    }
}

fn required_attr<'a>(node: Node<'a, '_>, attr: &str) -> Result<&'a str, SpecError> {
    node.attribute(attr).ok_or_else(|| {
        SpecError::InvalidFormat(format!(
            "missing required attribute '{attr}' on <{}>",
            node.tag_name().name()
        ))
    })
}

fn find_child<'a, 'input>(
    parent: Node<'a, 'input>,
    tag: &str,
) -> Result<Node<'a, 'input>, SpecError> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .ok_or_else(|| SpecError::InvalidFormat(format!("missing required <{tag}> section")))
}

fn is_required(node: Node<'_, '_>) -> bool {
    matches!(node.attribute("required"), Some("Y" | "y"))
}

fn collect_length_data_pairs(
    node: Node<'_, '_>,
    name_to_tag: &HashMap<String, u32>,
    fields: &HashMap<u32, FieldSpec>,
    pairs: &mut HashMap<u32, u32>,
) {
    let mut prev_length_tag: Option<u32> = None;
    for child in node.children().filter(|n| n.is_element()) {
        if child.tag_name().name() == "field" {
            if let Some(name) = child.attribute("name")
                && let Some(&tag) = name_to_tag.get(name)
                && let Some(spec) = fields.get(&tag)
            {
                if let Some(len_tag) = prev_length_tag
                    && spec.field_type == FieldType::Data
                {
                    pairs.insert(len_tag, tag);
                }
                prev_length_tag = if spec.field_type == FieldType::Length {
                    Some(tag)
                } else {
                    None
                };
                continue;
            }
            prev_length_tag = None;
        } else {
            prev_length_tag = None;
            collect_length_data_pairs(child, name_to_tag, fields, pairs);
        }
    }
}

fn compile_section<'a>(
    node: Node<'a, '_>,
    name_to_tag: &HashMap<String, u32>,
    components: &HashMap<&str, Node<'a, '_>>,
    visiting: &mut Vec<&'a str>,
) -> Result<SectionSpec, SpecError> {
    let mut allowed_tags = TagSet::new();
    let mut required_tags = Vec::new();
    let mut groups = Vec::new();
    let mut first_tag = None;

    expand_children(
        node,
        true,
        name_to_tag,
        components,
        visiting,
        &mut allowed_tags,
        &mut required_tags,
        &mut groups,
        &mut first_tag,
    )?;

    required_tags.sort_unstable();
    required_tags.dedup();

    Ok(SectionSpec {
        allowed_tags,
        required_tags,
        groups,
    })
}

fn compile_group<'a>(
    group_node: Node<'a, '_>,
    name_to_tag: &HashMap<String, u32>,
    components: &HashMap<&str, Node<'a, '_>>,
    visiting: &mut Vec<&'a str>,
) -> Result<GroupSpec, SpecError> {
    let group_name = required_attr(group_node, "name")?;
    let num_in_group_tag = *name_to_tag.get(group_name).ok_or_else(|| {
        SpecError::InvalidFormat(format!("group '{group_name}' not found in <fields>"))
    })?;

    let mut allowed_tags = TagSet::new();
    let mut required_tags = Vec::new();
    let mut nested_groups = Vec::new();
    let mut delimiter_tag = None;

    expand_children(
        group_node,
        true,
        name_to_tag,
        components,
        visiting,
        &mut allowed_tags,
        &mut required_tags,
        &mut nested_groups,
        &mut delimiter_tag,
    )?;

    let delimiter_tag = delimiter_tag.ok_or_else(|| {
        SpecError::InvalidFormat(format!("group '{group_name}' has no delimiter field"))
    })?;

    required_tags.sort_unstable();
    required_tags.dedup();

    Ok(GroupSpec {
        num_in_group_tag,
        name: group_name.to_string(),
        delimiter_tag,
        allowed_tags,
        required_tags,
        nested_groups,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_children<'a>(
    parent: Node<'a, '_>,
    parent_required: bool,
    name_to_tag: &HashMap<String, u32>,
    components: &HashMap<&str, Node<'a, '_>>,
    visiting: &mut Vec<&'a str>,
    allowed_tags: &mut TagSet,
    required_tags: &mut Vec<u32>,
    groups: &mut Vec<GroupSpec>,
    first_tag: &mut Option<u32>,
) -> Result<(), SpecError> {
    for child in parent.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "field" => {
                let name = required_attr(child, "name")?;
                let tag = *name_to_tag.get(name).ok_or_else(|| {
                    SpecError::InvalidFormat(format!("unknown field reference '{name}'"))
                })?;
                if first_tag.is_none() {
                    *first_tag = Some(tag);
                }
                allowed_tags.insert(tag);
                if parent_required && is_required(child) {
                    required_tags.push(tag);
                }
            }
            "group" => {
                let group = compile_group(child, name_to_tag, components, visiting)?;
                let num_tag = group.num_in_group_tag;
                if first_tag.is_none() {
                    *first_tag = Some(num_tag);
                }
                allowed_tags.insert(num_tag);
                if parent_required && is_required(child) {
                    required_tags.push(num_tag);
                }
                if !groups.iter().any(|g| g.num_in_group_tag == num_tag) {
                    groups.push(group);
                }
            }
            "component" => {
                let comp_name = required_attr(child, "name")?;
                if visiting.contains(&comp_name) {
                    return Err(SpecError::InvalidFormat(format!(
                        "cyclic component reference detected: '{comp_name}'"
                    )));
                }
                let comp_node = *components.get(comp_name).ok_or_else(|| {
                    SpecError::InvalidFormat(format!("unknown component reference '{comp_name}'"))
                })?;
                let effective_required = parent_required && is_required(child);
                visiting.push(comp_name);
                let result = expand_children(
                    comp_node,
                    effective_required,
                    name_to_tag,
                    components,
                    visiting,
                    allowed_tags,
                    required_tags,
                    groups,
                    first_tag,
                );
                visiting.pop();
                result?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn spec_error_display_and_source() {
        let io_err = Dictionary::from_file("specs/DOES_NOT_EXIST_XYZ.xml").unwrap_err();
        assert!(matches!(io_err, SpecError::Io(_)));
        assert!(!io_err.to_string().is_empty());
        assert!(io_err.source().is_some());

        let xml_err = Dictionary::from_xml("<fix><broken>").unwrap_err();
        assert!(matches!(xml_err, SpecError::Xml(_)));
        assert!(!xml_err.to_string().is_empty());
        assert!(xml_err.source().is_some());

        let fmt_err = Dictionary::from_xml("<notfix/>").unwrap_err();
        assert!(matches!(fmt_err, SpecError::InvalidFormat(_)));
        assert!(!fmt_err.to_string().is_empty());
        assert!(fmt_err.source().is_none());
    }

    #[test]
    fn tag_set_overflow_and_field_type_display() {
        let mut set = TagSet::new();
        assert!(set.insert(2000));
        assert!(!set.insert(2000)); // duplicate overflow insert
        assert!(set.insert(1500)); // sorted insert before 2000
        assert!(set.contains(1500));
        assert!(set.contains(2000));
        assert!(!set.contains(1750));

        assert_eq!(FieldType::parse("TAGNUM").unwrap(), FieldType::TagNum);

        let all_types = [
            (FieldType::Int, "INT"),
            (FieldType::Length, "LENGTH"),
            (FieldType::NumInGroup, "NUMINGROUP"),
            (FieldType::SeqNum, "SEQNUM"),
            (FieldType::TagNum, "TAGNUM"),
            (FieldType::DayOfMonth, "DAYOFMONTH"),
            (FieldType::Float, "FLOAT"),
            (FieldType::Qty, "QTY"),
            (FieldType::Price, "PRICE"),
            (FieldType::PriceOffset, "PRICEOFFSET"),
            (FieldType::Amt, "AMT"),
            (FieldType::Percentage, "PERCENTAGE"),
            (FieldType::Char, "CHAR"),
            (FieldType::Boolean, "BOOLEAN"),
            (FieldType::String, "STRING"),
            (FieldType::MultipleValueString, "MULTIPLEVALUESTRING"),
            (FieldType::Country, "COUNTRY"),
            (FieldType::Currency, "CURRENCY"),
            (FieldType::Exchange, "EXCHANGE"),
            (FieldType::MonthYear, "MONTHYEAR"),
            (FieldType::UtcTimestamp, "UTCTIMESTAMP"),
            (FieldType::UtcTimeOnly, "UTCTIMEONLY"),
            (FieldType::UtcDateOnly, "UTCDATEONLY"),
            (FieldType::LocalMktDate, "LOCALMKTDATE"),
            (FieldType::Data, "DATA"),
        ];
        for (ft, expected) in all_types {
            assert_eq!(ft.to_string(), expected);
        }
    }

    #[test]
    fn dictionary_inspection_and_xml_edge_cases() {
        let dict = Dictionary::from_file("specs/FIX44.xml").unwrap();
        let sym = dict.field_by_name("Symbol").unwrap();
        assert_eq!(sym.tag(), 55);
        assert_eq!(sym.name(), "Symbol");
        assert!(sym.allowed_values().is_empty());
        assert!(sym.is_allowed_value("ANYTHING"));
        assert_eq!(dict.tag_by_name("Symbol"), Some(55));

        let side = dict.field_by_name("Side").unwrap();
        assert!(!side.allowed_values().is_empty());

        let nos = dict.message("D").unwrap();
        assert_eq!(nos.msg_type(), "D");
        assert_eq!(nos.msg_cat(), "app");
        assert!(!nos.body().groups().is_empty());
        let parties = nos.body().find_group(453).unwrap();
        assert_eq!(parties.name(), "NoPartyIDs");
        assert!(!parties.nested_groups().is_empty());

        // Non-field/non-message/unknown child elements, group-first delimiter, sparse high tag (>2048)
        let custom_xml = r#"
        <fix type='FIX' major='4' minor='4'>
          <header>
            <field name='BeginString' required='Y'/>
            <field name='BodyLength' required='Y'/>
            <field name='MsgType' required='Y'/>
            <field name='SenderCompID' required='Y'/>
            <field name='TargetCompID' required='Y'/>
            <field name='MsgSeqNum' required='Y'/>
            <field name='UnknownLenScan'/>
            <unknown_elem/>
          </header>
          <trailer>
            <field name='CheckSum' required='Y'/>
          </trailer>
          <messages>
            <ignored/>
            <message name='Custom' msgtype='ZZ' msgcat='app'>
              <field name='HighTag' required='N'/>
              <group name='OuterGrp' required='N'>
                <group name='InnerGrp' required='N'>
                  <field name='HighTag' required='Y'/>
                </group>
              </group>
            </message>
          </messages>
          <fields>
            <ignored/>
            <field number='8' name='BeginString' type='STRING'/>
            <field number='9' name='BodyLength' type='LENGTH'/>
            <field number='10' name='CheckSum' type='STRING'/>
            <field number='34' name='MsgSeqNum' type='SEQNUM'/>
            <field number='35' name='MsgType' type='STRING'/>
            <field number='49' name='SenderCompID' type='STRING'/>
            <field number='56' name='TargetCompID' type='STRING'/>
            <field number='3000' name='HighTag' type='STRING'/>
            <field number='3001' name='OuterGrp' type='NUMINGROUP'/>
            <field number='3002' name='InnerGrp' type='NUMINGROUP'/>
            <field number='3003' name='UnknownLenScan' type='STRING'/>
          </fields>
        </fix>
        "#;
        let custom = Dictionary::from_xml(custom_xml).unwrap();
        assert_eq!(custom.field(3000).unwrap().name(), "HighTag");
        let grp = custom.message("ZZ").unwrap().body().find_group(3001).unwrap();
        assert_eq!(grp.delimiter_tag(), 3002);

        // Invalid XML error paths
        let bad_specs = [
            // Missing required attribute on <fix>
            "<fix type='FIX' major='4'><fields/><header/><trailer/><messages/></fix>",
            // Invalid field number
            "<fix major='4' minor='4'><fields><field number='abc' name='A' type='INT'/></fields><header/><trailer/><messages/></fix>",
            // Group not found in <fields>
            "<fix major='4' minor='4'><fields/><header><group name='MissingGrp'/></header><trailer/><messages/></fix>",
            // Unknown field reference in message
            "<fix major='4' minor='4'><fields/><header/><trailer/><messages><message name='M' msgtype='0'><field name='MissingField'/></message></messages></fix>",
            // Unknown component reference
            "<fix major='4' minor='4'><fields/><header/><trailer/><messages><message name='M' msgtype='0'><component name='MissingComp'/></message></messages></fix>",
            // Unresolved field name in collect_length_data_pairs
            "<fix major='4' minor='4'><fields/><header><field name='Ghost'/></header><trailer/><messages/></fix>",
        ];
        for bad in bad_specs {
            assert!(
                matches!(Dictionary::from_xml(bad), Err(SpecError::InvalidFormat(_))),
                "expected InvalidFormat for: {bad}"
            );
        }
    }
}
