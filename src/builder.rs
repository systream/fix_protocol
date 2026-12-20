use std::borrow::Cow;

use time::OffsetDateTime;

use crate::field::{FieldValue, InlineStr};
use crate::tags::{MSG_SEQ_NUM, MSG_TYPE, SENDER_COMP_ID, SENDING_TIME, TARGET_COMP_ID};
use crate::wire::{
    push_tag_bytes, push_tag_field_value, push_tag_timestamp, push_tag_u64,
};
use crate::{Auth, CHECKSUM_LEN, Field, FixVersion, Message};

/// Typestate marker indicating that required FIX field `F` has not been set yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct Missing<F>(core::marker::PhantomData<F>);

/// Typestate marker indicating that required FIX field `F` has been set.
#[derive(Debug, Clone, Copy, Default)]
pub struct Set<F>(core::marker::PhantomData<F>);

/// Compile-time typed field setter powering `.with(TAG, value)` on generated FIX builders.
pub trait WithField<Tag, Val> {
    type Output;
    fn with_field(self, tag: Tag, value: Val) -> Self::Output;
}

/// Compile-time typed repeating-group appender powering `.add(GROUP_TAG, entry)` on generated FIX builders.
pub trait AddGroupEntry<Tag, Entry> {
    type Output;
    fn add_entry(self, tag: Tag, entry: Entry) -> Self::Output;
}

#[derive(Debug, Clone)]
enum BuilderSlot {
    /// A typed FIX field at XML definition index `slot`.
    /// When `auto_len_tag != 0`, that length tag is emitted automatically right before `tag`
    /// unless it was already emitted immediately prior.
    Field {
        slot: u16,
        tag: u32,
        auto_len_tag: u32,
        value: FieldValue,
    },
    /// A single repeating group entry belonging to group `num_tag` at XML index `slot`.
    GroupEntry {
        slot: u16,
        num_tag: u32,
        entry: SparseBuilder,
    },
    /// A custom/non-standard raw FIX field added via `with_raw_field`.
    Raw(Field),
}

impl BuilderSlot {
    #[inline(always)]
    fn sort_key(&self) -> u16 {
        match self {
            BuilderSlot::Field { slot, .. } | BuilderSlot::GroupEntry { slot, .. } => *slot,
            BuilderSlot::Raw(_) => u16::MAX,
        }
    }
}

/// Compact 24-byte sparse backing storage shared by all generated FIX typestate builders.
///
/// Only stores fields that were actually populated (rather than one `Option` slot per tag in the
/// FIX spec), while preserving XML delimiter ordering for repeating groups and automatic
/// `Length`+`Data` pairing.
#[derive(Debug, Clone, Default)]
pub(crate) struct SparseBuilder {
    items: Vec<BuilderSlot>,
}

impl SparseBuilder {
    #[inline]
    pub(crate) fn new() -> Self {
        Self { items: Vec::new() }
    }

    #[inline]
    fn ensure_initial_cap(&mut self) {
        if self.items.is_empty() {
            self.items.reserve(16);
        }
    }

    #[inline]
    pub(crate) fn set_field(
        &mut self,
        slot: u16,
        tag: u32,
        auto_len_tag: u32,
        value: FieldValue,
    ) {
        for item in &mut self.items {
            if let BuilderSlot::Field {
                slot: s,
                value: existing,
                ..
            } = item
                && *s == slot
            {
                *existing = value;
                return;
            }
        }
        self.ensure_initial_cap();
        self.items.push(BuilderSlot::Field {
            slot,
            tag,
            auto_len_tag,
            value,
        });
    }

    #[inline]
    pub(crate) fn set_multi_enum(
        &mut self,
        slot: u16,
        tag: u32,
        values: impl IntoIterator<Item = &'static str>,
    ) {
        let mut iter = values.into_iter();
        let Some(first) = iter.next() else {
            self.items
                .retain(|it| !matches!(it, BuilderSlot::Field { slot: s, .. } if *s == slot));
            return;
        };
        let Some(second) = iter.next() else {
            self.set_field(slot, tag, 0, FieldValue::Static(first));
            return;
        };

        let mut stack = [0u8; 23];
        let mut len = 0usize;
        let mut overflow: Option<String> = None;

        let mut push_part = |part: &str, with_space: bool| {
            let need = part.len() + usize::from(with_space);
            if let Some(ref mut s) = overflow {
                if with_space {
                    s.push(' ');
                }
                s.push_str(part);
            } else if len + need <= stack.len() {
                if with_space {
                    stack[len] = b' ';
                    len += 1;
                }
                stack[len..len + part.len()].copy_from_slice(part.as_bytes());
                len += part.len();
            } else {
                let mut s = String::with_capacity(len + need + 8);
                s.push_str(std::str::from_utf8(&stack[..len]).expect("ASCII enum values"));
                if with_space {
                    s.push(' ');
                }
                s.push_str(part);
                overflow = Some(s);
            }
        };

        push_part(first, false);
        push_part(second, true);
        for v in iter {
            push_part(v, true);
        }

        let val = match overflow {
            Some(s) => FieldValue::Text(s),
            None => FieldValue::Inline(
                InlineStr::try_from_str(
                    std::str::from_utf8(&stack[..len]).expect("valid UTF-8"),
                )
                .expect("fits in InlineStr"),
            ),
        };
        self.set_field(slot, tag, 0, val);
    }

    #[inline]
    pub(crate) fn set_group(
        &mut self,
        slot: u16,
        num_tag: u32,
        entries: impl IntoIterator<Item = SparseBuilder>,
    ) {
        self.items
            .retain(|it| !matches!(it, BuilderSlot::GroupEntry { slot: s, .. } if *s == slot));
        let iter = entries.into_iter();
        let (lower, _) = iter.size_hint();
        if lower > 0 {
            self.items.reserve(lower);
        }
        for entry in iter {
            self.items.push(BuilderSlot::GroupEntry {
                slot,
                num_tag,
                entry,
            });
        }
    }

    #[inline]
    pub(crate) fn add_group_entry(&mut self, slot: u16, num_tag: u32, entry: SparseBuilder) {
        self.ensure_initial_cap();
        self.items.push(BuilderSlot::GroupEntry {
            slot,
            num_tag,
            entry,
        });
    }

    #[inline]
    pub(crate) fn push_raw_field(&mut self, field: Field) {
        self.ensure_initial_cap();
        self.items.push(BuilderSlot::Raw(field));
    }

    #[inline]
    fn needs_ordered_emit(&self) -> bool {
        self.items.iter().any(|it| {
            matches!(
                it,
                BuilderSlot::GroupEntry { .. }
                    | BuilderSlot::Field {
                        auto_len_tag: 1..,
                        ..
                    }
            )
        })
    }

    /// Stable in-place insertion sort by `sort_key` (fast and zero-allocation for small field counts).
    fn sort_items_by_slot(items: &mut [BuilderSlot]) {
        for i in 1..items.len() {
            let key = items[i].sort_key();
            let mut j = i;
            while j > 0 && items[j - 1].sort_key() > key {
                items.swap(j - 1, j);
                j -= 1;
            }
        }
    }

    /// Builds a stably-sorted index order into `self.items` without cloning `BuilderSlot`s.
    fn sorted_indices(&self, stack_buf: &mut [usize; 32]) -> SortedOrder {
        let len = self.items.len();
        if len <= 32 {
            for (i, slot) in stack_buf.iter_mut().enumerate().take(len) {
                *slot = i;
            }
            for i in 1..len {
                let idx = stack_buf[i];
                let key = self.items[idx].sort_key();
                let mut j = i;
                while j > 0 && self.items[stack_buf[j - 1]].sort_key() > key {
                    stack_buf[j] = stack_buf[j - 1];
                    j -= 1;
                }
                stack_buf[j] = idx;
            }
            SortedOrder::Stack(len)
        } else {
            let mut indices: Vec<usize> = (0..len).collect();
            indices.sort_by_key(|&i| self.items[i].sort_key());
            SortedOrder::Heap(indices)
        }
    }

    pub(crate) fn write_fields(&self, out: &mut Vec<Field>, require_xml_order: bool) {
        if !require_xml_order && !self.needs_ordered_emit() {
            out.reserve(self.items.len());
            for item in &self.items {
                match item {
                    BuilderSlot::Field { tag, value, .. } => {
                        out.push(Field::new(*tag, value.clone()));
                    }
                    BuilderSlot::Raw(f) => out.push(f.clone()),
                    BuilderSlot::GroupEntry { .. } => unreachable!(),
                }
            }
            return;
        }

        let mut stack_buf = [0usize; 32];
        let order = self.sorted_indices(&mut stack_buf);
        let idxs = order.as_slice(&stack_buf);

        out.reserve(idxs.len());
        let mut last_tag: Option<u32> = None;
        let mut i = 0;
        while i < idxs.len() {
            match &self.items[idxs[i]] {
                BuilderSlot::Field {
                    tag,
                    auto_len_tag,
                    value,
                    ..
                } => {
                    if *auto_len_tag != 0 && last_tag != Some(*auto_len_tag) {
                        out.push(Field::new(*auto_len_tag, value.byte_len() as u32));
                    }
                    out.push(Field::new(*tag, value.clone()));
                    last_tag = Some(*tag);
                    i += 1;
                }
                BuilderSlot::GroupEntry { slot, num_tag, .. } => {
                    let group_slot = *slot;
                    let group_num_tag = *num_tag;
                    let start = i;
                    while i < idxs.len()
                        && matches!(
                            &self.items[idxs[i]],
                            BuilderSlot::GroupEntry { slot: s, .. } if *s == group_slot
                        )
                    {
                        i += 1;
                    }
                    let count = (i - start) as u32;
                    out.push(Field::new(group_num_tag, count));
                    for &idx in &idxs[start..i] {
                        if let BuilderSlot::GroupEntry { entry, .. } = &self.items[idx] {
                            entry.write_fields(out, true);
                        }
                    }
                    last_tag = None;
                }
                BuilderSlot::Raw(f) => {
                    out.push(f.clone());
                    last_tag = Some(f.tag);
                    i += 1;
                }
            }
        }
    }

    pub(crate) fn into_fields(mut self, out: &mut Vec<Field>, require_xml_order: bool) {
        if !require_xml_order && !self.needs_ordered_emit() {
            out.reserve(self.items.len());
            for item in self.items {
                match item {
                    BuilderSlot::Field { tag, value, .. } => {
                        out.push(Field::new(tag, value));
                    }
                    BuilderSlot::Raw(f) => out.push(f),
                    BuilderSlot::GroupEntry { .. } => unreachable!(),
                }
            }
            return;
        }

        Self::sort_items_by_slot(&mut self.items);
        out.reserve(self.items.len());

        let mut iter = self.items.into_iter().peekable();
        let mut last_tag: Option<u32> = None;
        while let Some(item) = iter.next() {
            match item {
                BuilderSlot::Field {
                    tag,
                    auto_len_tag,
                    value,
                    ..
                } => {
                    if auto_len_tag != 0 && last_tag != Some(auto_len_tag) {
                        out.push(Field::new(auto_len_tag, value.byte_len() as u32));
                    }
                    out.push(Field::new(tag, value));
                    last_tag = Some(tag);
                }
                BuilderSlot::GroupEntry {
                    slot: group_slot,
                    num_tag,
                    entry,
                } => {
                    let count_pos = out.len();
                    out.push(Field::new(num_tag, 0u32));
                    let mut count = 1u32;
                    entry.into_fields(out, true);
                    while matches!(
                        iter.peek(),
                        Some(BuilderSlot::GroupEntry { slot, .. }) if *slot == group_slot
                    ) {
                        if let Some(BuilderSlot::GroupEntry { entry, .. }) = iter.next() {
                            count += 1;
                            entry.into_fields(out, true);
                        }
                    }
                    out[count_pos].value = FieldValue::Number(count);
                    last_tag = None;
                }
                BuilderSlot::Raw(f) => {
                    last_tag = Some(f.tag);
                    out.push(f);
                }
            }
        }
    }

    pub(crate) fn write_wire_fields(&self, out: &mut Vec<u8>, require_xml_order: bool) {
        if !require_xml_order && !self.needs_ordered_emit() {
            for item in &self.items {
                match item {
                    BuilderSlot::Field { tag, value, .. } => {
                        push_tag_field_value(out, *tag, value);
                    }
                    BuilderSlot::Raw(f) => {
                        push_tag_field_value(out, f.tag, &f.value);
                    }
                    BuilderSlot::GroupEntry { .. } => unreachable!(),
                }
            }
            return;
        }

        let mut stack_buf = [0usize; 32];
        let order = self.sorted_indices(&mut stack_buf);
        let idxs = order.as_slice(&stack_buf);

        let mut last_tag: Option<u32> = None;
        let mut i = 0;
        while i < idxs.len() {
            match &self.items[idxs[i]] {
                BuilderSlot::Field {
                    tag,
                    auto_len_tag,
                    value,
                    ..
                } => {
                    if *auto_len_tag != 0 && last_tag != Some(*auto_len_tag) {
                        push_tag_u64(out, *auto_len_tag, value.byte_len() as u64);
                    }
                    push_tag_field_value(out, *tag, value);
                    last_tag = Some(*tag);
                    i += 1;
                }
                BuilderSlot::GroupEntry { slot, num_tag, .. } => {
                    let group_slot = *slot;
                    let group_num_tag = *num_tag;
                    let start = i;
                    while i < idxs.len()
                        && matches!(
                            &self.items[idxs[i]],
                            BuilderSlot::GroupEntry { slot: s, .. } if *s == group_slot
                        )
                    {
                        i += 1;
                    }
                    push_tag_u64(out, group_num_tag, (i - start) as u64);
                    for &idx in &idxs[start..i] {
                        if let BuilderSlot::GroupEntry { entry, .. } = &self.items[idx] {
                            entry.write_wire_fields(out, true);
                        }
                    }
                    last_tag = None;
                }
                BuilderSlot::Raw(f) => {
                    push_tag_field_value(out, f.tag, &f.value);
                    last_tag = Some(f.tag);
                    i += 1;
                }
            }
        }
    }

    pub(crate) fn to_message(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> Message {
        let mut body = Vec::with_capacity(self.items.len());
        self.write_fields(&mut body, false);
        Message::from_parts(
            FixVersion::from_begin_string(begin_string),
            Cow::Borrowed(msg_type),
            auth.clone(),
            msg_seq_num,
            body,
            None,
        )
    }

    pub(crate) fn into_message(
        self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> Message {
        let mut body = Vec::with_capacity(self.items.len());
        self.into_fields(&mut body, false);
        Message::from_parts(
            FixVersion::from_begin_string(begin_string),
            Cow::Borrowed(msg_type),
            auth.clone(),
            msg_seq_num,
            body,
            None,
        )
    }

    pub(crate) fn encode_into_bytes(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        let ver = begin_string.as_bytes();
        let prefix_reserve = ver.len() + 26;
        let estimated_body = 64 + auth.sender().len() + auth.target().len() + self.items.len() * 16;
        out.reserve(prefix_reserve + estimated_body + CHECKSUM_LEN);
        out.resize(prefix_reserve, 0);

        push_tag_bytes(out, MSG_TYPE, msg_type.as_bytes());
        push_tag_bytes(out, SENDER_COMP_ID, auth.sender().as_bytes());
        push_tag_bytes(out, TARGET_COMP_ID, auth.target().as_bytes());
        push_tag_u64(out, MSG_SEQ_NUM, msg_seq_num);
        push_tag_timestamp(out, SENDING_TIME, OffsetDateTime::now_utc());

        self.write_wire_fields(out, false);

        let body_len = out.len() - prefix_reserve;
        Message::finalize_frame(out, ver, prefix_reserve, body_len);
    }

    pub(crate) fn encode_into(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut String,
    ) {
        let mut bytes = std::mem::take(out).into_bytes();
        self.encode_into_bytes(begin_string, msg_type, auth, msg_seq_num, &mut bytes);
        *out = String::from_utf8(bytes).expect("encoded FIX message is valid UTF-8");
    }

    pub(crate) fn encode(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> String {
        let mut bytes = Vec::new();
        self.encode_into_bytes(begin_string, msg_type, auth, msg_seq_num, &mut bytes);
        String::from_utf8(bytes).expect("encoded FIX message is valid UTF-8")
    }
}

enum SortedOrder {
    Stack(usize),
    Heap(Vec<usize>),
}

impl SortedOrder {
    #[inline]
    fn as_slice<'a>(&'a self, stack_buf: &'a [usize; 32]) -> &'a [usize] {
        match self {
            SortedOrder::Stack(len) => &stack_buf[..*len],
            SortedOrder::Heap(v) => v.as_slice(),
        }
    }
}
