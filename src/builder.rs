use std::borrow::Cow;

use time::OffsetDateTime;

use crate::field::{FieldValue, InlineStr};
use crate::tags::{BEGIN_STRING, MSG_SEQ_NUM, MSG_TYPE, SENDER_COMP_ID, SENDING_TIME, TARGET_COMP_ID};
use crate::wire::{
    SOH, push_tag_bytes_checked, push_tag_field_value_checked, push_tag_timestamp_checked,
    push_tag_u64,
};
use crate::{Auth, CHECKSUM_LEN, EncodeError, Field, FixVersion, Message};

/// Non-empty collection guaranteed at compile time to contain at least one element.
///
/// Used with `.with(...)` on required FIX repeating groups and required multi-enum fields
/// so empty iterators cannot bypass typestate guarantees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmpty<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> NonEmpty<T> {
    #[inline]
    pub fn new(first: T, rest: impl IntoIterator<Item = T>) -> Self {
        Self {
            first,
            rest: rest.into_iter().collect(),
        }
    }

    #[inline]
    pub fn singleton(first: T) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    #[inline]
    pub fn try_from_iter(iter: impl IntoIterator<Item = T>) -> Option<Self> {
        let mut iter = iter.into_iter();
        let first = iter.next()?;
        Some(Self {
            first,
            rest: iter.collect(),
        })
    }
}

impl<T> IntoIterator for NonEmpty<T> {
    type Item = T;
    type IntoIter = std::iter::Chain<std::iter::Once<T>, std::vec::IntoIter<T>>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.first).chain(self.rest)
    }
}

/// Marker trait for iterables statically guaranteed to yield at least one `T`.
///
/// Implemented for [`NonEmpty<T>`] and non-empty arrays `[T; 1]`..`[T; 32]`.
pub trait NonEmptyIter<T>: IntoIterator<Item = T> {}

impl<T> NonEmptyIter<T> for NonEmpty<T> {}

macro_rules! impl_non_empty_arrays {
    ($($n:literal),* $(,)?) => {
        $(impl<T> NonEmptyIter<T> for [T; $n] {})*
    };
}

impl_non_empty_arrays!(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
);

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
        let mut i = 0;
        while i < idxs.len() {
            match &self.items[idxs[i]] {
                BuilderSlot::Field {
                    tag,
                    auto_len_tag,
                    value,
                    ..
                } => {
                    // If the immediately following slot is a DATA field paired with this LENGTH tag,
                    // synchronize the length value with the DATA field's actual byte length.
                    if let Some(&next_idx) = idxs.get(i + 1)
                        && let BuilderSlot::Field {
                            auto_len_tag: next_len_tag,
                            value: next_val,
                            ..
                        } = &self.items[next_idx]
                        && *next_len_tag == *tag
                    {
                        out.push(Field::new(*tag, FieldValue::from(next_val.byte_len() as u64)));
                        i += 1;
                        continue;
                    }
                    if *auto_len_tag != 0
                        && !matches!(out.last(), Some(prev) if prev.tag == *auto_len_tag)
                    {
                        out.push(Field::new(
                            *auto_len_tag,
                            FieldValue::from(value.byte_len() as u64),
                        ));
                    }
                    if *auto_len_tag != 0 {
                        out.push(Field::new_data(*tag, value.clone()));
                    } else {
                        out.push(Field::new(*tag, value.clone()));
                    }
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
                    let count = (i - start) as u64;
                    out.push(Field::new(group_num_tag, FieldValue::from(count)));
                    for &idx in &idxs[start..i] {
                        if let BuilderSlot::GroupEntry { entry, .. } = &self.items[idx] {
                            entry.write_fields(out, true);
                        }
                    }
                }
                BuilderSlot::Raw(f) => {
                    out.push(f.clone());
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
        while let Some(item) = iter.next() {
            match item {
                BuilderSlot::Field {
                    tag,
                    auto_len_tag,
                    value,
                    ..
                } => {
                    if let Some(BuilderSlot::Field {
                        auto_len_tag: next_len_tag,
                        value: next_val,
                        ..
                    }) = iter.peek()
                        && *next_len_tag == tag
                    {
                        out.push(Field::new(tag, FieldValue::from(next_val.byte_len() as u64)));
                        continue;
                    }
                    if auto_len_tag != 0
                        && !matches!(out.last(), Some(prev) if prev.tag == auto_len_tag)
                    {
                        out.push(Field::new(
                            auto_len_tag,
                            FieldValue::from(value.byte_len() as u64),
                        ));
                    }
                    if auto_len_tag != 0 {
                        out.push(Field::new_data(tag, value));
                    } else {
                        out.push(Field::new(tag, value));
                    }
                }
                BuilderSlot::GroupEntry {
                    slot: group_slot,
                    num_tag,
                    entry,
                } => {
                    let count_pos = out.len();
                    out.push(Field::new(num_tag, 0u32));
                    let mut count = 1u64;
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
                    out[count_pos].value = FieldValue::from(count);
                }
                BuilderSlot::Raw(f) => {
                    out.push(f);
                }
            }
        }
    }

    pub(crate) fn try_write_wire_fields(
        &self,
        out: &mut Vec<u8>,
        require_xml_order: bool,
    ) -> Result<(), EncodeError> {
        if !require_xml_order && !self.needs_ordered_emit() {
            for item in &self.items {
                match item {
                    BuilderSlot::Field { tag, value, .. } => {
                        push_tag_field_value_checked(out, *tag, value, false)?;
                    }
                    BuilderSlot::Raw(f) => {
                        push_tag_field_value_checked(out, f.tag, &f.value, f.is_data)?;
                    }
                    BuilderSlot::GroupEntry { .. } => unreachable!(),
                }
            }
            return Ok(());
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
                    if let Some(&next_idx) = idxs.get(i + 1)
                        && let BuilderSlot::Field {
                            auto_len_tag: next_len_tag,
                            value: next_val,
                            ..
                        } = &self.items[next_idx]
                        && *next_len_tag == *tag
                    {
                        push_tag_u64(out, *tag, next_val.byte_len() as u64);
                        last_tag = Some(*tag);
                        i += 1;
                        continue;
                    }
                    let is_data = *auto_len_tag != 0;
                    if is_data && last_tag != Some(*auto_len_tag) {
                        push_tag_u64(out, *auto_len_tag, value.byte_len() as u64);
                    }
                    push_tag_field_value_checked(out, *tag, value, is_data)?;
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
                            entry.try_write_wire_fields(out, true)?;
                        }
                    }
                    last_tag = None;
                }
                BuilderSlot::Raw(f) => {
                    push_tag_field_value_checked(out, f.tag, &f.value, f.is_data)?;
                    last_tag = Some(f.tag);
                    i += 1;
                }
            }
        }
        Ok(())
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

    pub(crate) fn try_encode_into_bytes(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        out.clear();
        let ver = begin_string.as_bytes();
        if ver.is_empty() {
            return Err(EncodeError::EmptyHeaderField { tag: BEGIN_STRING });
        }
        if ver.contains(&SOH) {
            return Err(EncodeError::ContainsDelimiter { tag: BEGIN_STRING });
        }
        if msg_type.is_empty() {
            return Err(EncodeError::EmptyHeaderField { tag: MSG_TYPE });
        }
        if auth.sender().is_empty() {
            return Err(EncodeError::EmptyHeaderField { tag: SENDER_COMP_ID });
        }
        if auth.target().is_empty() {
            return Err(EncodeError::EmptyHeaderField { tag: TARGET_COMP_ID });
        }

        let prefix_reserve = ver.len() + 26;
        let estimated_body = 64 + auth.sender().len() + auth.target().len() + self.items.len() * 16;
        out.reserve(prefix_reserve + estimated_body + CHECKSUM_LEN);
        out.resize(prefix_reserve, 0);

        push_tag_bytes_checked(out, MSG_TYPE, msg_type.as_bytes())?;
        push_tag_bytes_checked(out, SENDER_COMP_ID, auth.sender().as_bytes())?;
        push_tag_bytes_checked(out, TARGET_COMP_ID, auth.target().as_bytes())?;
        push_tag_u64(out, MSG_SEQ_NUM, msg_seq_num);
        push_tag_timestamp_checked(out, SENDING_TIME, OffsetDateTime::now_utc())?;

        self.try_write_wire_fields(out, false)?;

        let body_len = out.len() - prefix_reserve;
        Message::finalize_frame(out, ver, prefix_reserve, body_len);
        Ok(())
    }

    pub(crate) fn try_encode_into(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut String,
    ) -> Result<(), EncodeError> {
        let mut bytes = std::mem::take(out).into_bytes();
        let res = self.try_encode_into_bytes(begin_string, msg_type, auth, msg_seq_num, &mut bytes);
        if res.is_err() {
            bytes.clear();
        }
        *out = String::from_utf8(bytes).expect("encoded FIX message is valid UTF-8");
        res
    }

    pub(crate) fn try_encode(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> Result<String, EncodeError> {
        let mut bytes = Vec::new();
        self.try_encode_into_bytes(begin_string, msg_type, auth, msg_seq_num, &mut bytes)?;
        Ok(String::from_utf8(bytes).expect("encoded FIX message is valid UTF-8"))
    }

    pub(crate) fn encode_into_bytes(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut Vec<u8>,
    ) {
        self.try_encode_into_bytes(begin_string, msg_type, auth, msg_seq_num, out)
            .expect("invalid FIX field value during encoding");
    }

    pub(crate) fn encode_into(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
        out: &mut String,
    ) {
        self.try_encode_into(begin_string, msg_type, auth, msg_seq_num, out)
            .expect("invalid FIX field value during encoding");
    }

    pub(crate) fn encode(
        &self,
        begin_string: &'static str,
        msg_type: &'static str,
        auth: &Auth,
        msg_seq_num: u64,
    ) -> String {
        self.try_encode(begin_string, msg_type, auth, msg_seq_num)
            .expect("invalid FIX field value during encoding")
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
