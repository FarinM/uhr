use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::types::{UInt32Type, UInt64Type};
use arrow_array::{
    Array, ArrayRef, ArrowPrimitiveType, BooleanArray, ListArray, PrimitiveArray, RecordBatch,
    StringArray, UInt32Array, UInt64Array,
};
use arrow_buffer::OffsetBuffer;
use arrow_schema::{Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;

use super::{Error, Recording, Result};

pub(crate) struct Column {
    name: &'static str,
    array: ArrayRef,
    nullable: bool,
}

impl Column {
    pub fn u32(name: &'static str, values: impl IntoIterator<Item = u32>) -> Self {
        Self::new(name, UInt32Array::from_iter_values(values), false)
    }

    pub fn u64(name: &'static str, values: impl IntoIterator<Item = u64>) -> Self {
        Self::new(name, UInt64Array::from_iter_values(values), false)
    }

    pub fn optional_u32(name: &'static str, values: impl IntoIterator<Item = Option<u32>>) -> Self {
        Self::new(name, values.into_iter().collect::<UInt32Array>(), true)
    }

    pub fn optional_u64(name: &'static str, values: impl IntoIterator<Item = Option<u64>>) -> Self {
        Self::new(name, values.into_iter().collect::<UInt64Array>(), true)
    }

    pub fn string<'a>(name: &'static str, values: impl IntoIterator<Item = &'a str>) -> Self {
        Self::new(name, StringArray::from_iter_values(values), false)
    }

    pub fn optional_string<'a>(
        name: &'static str,
        values: impl IntoIterator<Item = Option<&'a str>>,
    ) -> Self {
        Self::new(name, values.into_iter().collect::<StringArray>(), true)
    }

    pub fn bool(name: &'static str, values: impl IntoIterator<Item = bool>) -> Self {
        let values: Vec<bool> = values.into_iter().collect();
        Self::new(name, BooleanArray::from(values), false)
    }

    /// The ids of a table whose rows others refer to: each row's place.
    pub fn ids(name: &'static str, rows: usize) -> Self {
        Self::u32(name, 0..rows as u32)
    }

    pub fn u32_lists<'a>(name: &'static str, lists: impl IntoIterator<Item = &'a [u32]>) -> Self {
        Self::lists::<UInt32Type>(name, lists)
    }

    pub fn u64_lists<'a>(name: &'static str, lists: impl IntoIterator<Item = &'a [u64]>) -> Self {
        Self::lists::<UInt64Type>(name, lists)
    }

    fn lists<'a, T: ArrowPrimitiveType>(
        name: &'static str,
        lists: impl IntoIterator<Item = &'a [T::Native]>,
    ) -> Self {
        let lists: Vec<&[T::Native]> = lists.into_iter().collect();
        let item = Arc::new(Field::new("item", T::DATA_TYPE, false));
        let offsets = OffsetBuffer::from_lengths(lists.iter().map(|list| list.len()));
        let values =
            PrimitiveArray::<T>::from_iter_values(lists.iter().copied().flatten().copied());
        let array = ListArray::new(item, offsets, Arc::new(values), None);
        Self::new(name, array, false)
    }

    fn new(name: &'static str, array: impl Array + 'static, nullable: bool) -> Self {
        Self {
            name,
            array: Arc::new(array),
            nullable,
        }
    }
}

/// The rows of one table file of a recording: the file's name, and its
/// columns as they are written and as they are read back.
pub(crate) trait Rows: Sized {
    const FILE: &'static str;

    /// Whether the table was added to the format since recordings were
    /// first written: a recording without its file reads as having no rows.
    const ADDED: bool = false;

    fn columns(rows: &[Self]) -> Vec<Column>;

    fn read(table: &Table) -> Result<Vec<Self>>;

    /// Why the rows break the format, if they do, in the recording they
    /// are of.
    fn check(_rows: &[Self], _recording: &Recording) -> Result<(), String> {
        Ok(())
    }
}

pub(crate) fn write_rows<R: Rows>(dir: &Path, rows: &[R]) -> Result<()> {
    write(&dir.join(R::FILE), R::columns(rows))
}

pub(crate) fn check_rows<R: Rows>(rows: &[R], recording: &Recording) -> Result<(), String> {
    R::check(rows, recording)
}

pub(crate) fn read_rows<R: Rows>(dir: &Path) -> Result<Vec<R>> {
    let path = dir.join(R::FILE);
    if R::ADDED && !path.exists() {
        return Ok(Vec::new());
    }
    R::read(&Table::read(&path)?)
}

pub(crate) fn write(path: &Path, columns: Vec<Column>) -> Result<()> {
    let fields: Vec<Field> = columns
        .iter()
        .map(|c| Field::new(c.name, c.array.data_type().clone(), c.nullable))
        .collect();
    let schema = Arc::new(Schema::new(fields));
    let arrays = columns.into_iter().map(|c| c.array).collect();
    let batch =
        RecordBatch::try_new(schema.clone(), arrays).map_err(Error::arrow("building", path))?;

    let properties = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let file = File::create(path).map_err(Error::io("creating", path))?;
    let mut writer = ArrowWriter::try_new(file, schema, Some(properties))
        .map_err(Error::parquet("writing", path))?;
    writer
        .write(&batch)
        .map_err(Error::parquet("writing", path))?;
    writer.close().map_err(Error::parquet("writing", path))?;
    Ok(())
}

/// A table read back from disk. Getters fail on missing columns, wrong
/// types and unexpected nulls, so callers get plain values.
pub(crate) struct Table {
    path: PathBuf,
    batch: RecordBatch,
}

impl Table {
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(Error::io("opening", path))?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(Error::parquet("reading", path))?;
        let schema = builder.schema().clone();
        let batches = builder
            .build()
            .map_err(Error::parquet("reading", path))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Error::arrow("reading", path))?;
        let batch = arrow_select::concat::concat_batches(&schema, &batches)
            .map_err(Error::arrow("reading", path))?;
        Ok(Self {
            path: path.to_owned(),
            batch,
        })
    }

    /// An error for a table that can be read but breaks the format.
    pub fn invalid(&self, reason: impl Into<String>) -> Error {
        Error::Invalid {
            path: self.path.clone(),
            reason: reason.into(),
        }
    }

    pub fn len(&self) -> usize {
        self.batch.num_rows()
    }

    pub fn u32(&self, column: &str) -> Result<Vec<u32>> {
        self.required::<UInt32Type>(column)
    }

    pub fn u64(&self, column: &str) -> Result<Vec<u64>> {
        self.required::<UInt64Type>(column)
    }

    pub fn optional_u32(&self, column: &str) -> Result<Vec<Option<u32>>> {
        Ok(self.primitive::<UInt32Type>(column)?.iter().collect())
    }

    pub fn optional_u64(&self, column: &str) -> Result<Vec<Option<u64>>> {
        Ok(self.primitive::<UInt64Type>(column)?.iter().collect())
    }

    pub fn string(&self, column: &str) -> Result<Vec<String>> {
        let array = self.array::<StringArray>(column)?;
        self.check_no_nulls(column, array)?;
        Ok(array.iter().flatten().map(str::to_owned).collect())
    }

    pub fn optional_string(&self, column: &str) -> Result<Vec<Option<String>>> {
        let array = self.array::<StringArray>(column)?;
        Ok(array.iter().map(|v| v.map(str::to_owned)).collect())
    }

    pub fn bool(&self, column: &str) -> Result<Vec<bool>> {
        let array = self.array::<BooleanArray>(column)?;
        self.check_no_nulls(column, array)?;
        Ok(array.iter().flatten().collect())
    }

    /// Checks the ids of a table whose rows others refer to.
    pub fn check_ids(&self, column: &str) -> Result<()> {
        let ids = self.u32(column)?;
        if ids.iter().enumerate().any(|(i, &id)| id as usize != i) {
            return Err(self.invalid(format!("{column} must count up from 0 in row order")));
        }
        Ok(())
    }

    pub fn u32_lists(&self, column: &str) -> Result<Vec<Vec<u32>>> {
        self.lists::<UInt32Type>(column)
    }

    pub fn u64_lists(&self, column: &str) -> Result<Vec<Vec<u64>>> {
        self.lists::<UInt64Type>(column)
    }

    /// Columns added to the format since recordings were first written,
    /// which read as all null from a recording without them.
    pub fn added_u32(&self, column: &str) -> Result<Vec<Option<u32>>> {
        self.added(column, Self::optional_u32)
    }

    pub fn added_u64(&self, column: &str) -> Result<Vec<Option<u64>>> {
        self.added(column, Self::optional_u64)
    }

    pub fn added_string(&self, column: &str) -> Result<Vec<Option<String>>> {
        self.added(column, Self::optional_string)
    }

    pub fn added_bool(&self, column: &str) -> Result<Vec<Option<bool>>> {
        self.added(column, |table, column| {
            Ok(table.bool(column)?.into_iter().map(Some).collect())
        })
    }

    fn added<T: Clone>(
        &self,
        column: &str,
        read: fn(&Self, &str) -> Result<Vec<Option<T>>>,
    ) -> Result<Vec<Option<T>>> {
        match self.batch.column_by_name(column) {
            Some(_) => read(self, column),
            None => Ok(vec![None; self.len()]),
        }
    }

    fn lists<T: ArrowPrimitiveType>(&self, column: &str) -> Result<Vec<Vec<T::Native>>> {
        let array = self.array::<ListArray>(column)?;
        self.check_no_nulls(column, array)?;
        let values = array
            .values()
            .as_any()
            .downcast_ref::<PrimitiveArray<T>>()
            .ok_or_else(|| {
                self.invalid(format!("column {column} is not a list of {}", T::DATA_TYPE))
            })?;
        self.check_no_nulls(column, values)?;
        let values = values.values();
        Ok(array
            .offsets()
            .windows(2)
            .map(|w| values[w[0] as usize..w[1] as usize].to_vec())
            .collect())
    }

    fn required<T: ArrowPrimitiveType>(&self, column: &str) -> Result<Vec<T::Native>> {
        let array = self.primitive::<T>(column)?;
        self.check_no_nulls(column, array)?;
        Ok(array.values().to_vec())
    }

    fn primitive<T: ArrowPrimitiveType>(&self, column: &str) -> Result<&PrimitiveArray<T>> {
        self.array::<PrimitiveArray<T>>(column)
    }

    fn array<T: Array + 'static>(&self, column: &str) -> Result<&T> {
        let array = self
            .batch
            .column_by_name(column)
            .ok_or_else(|| self.invalid(format!("missing column {column}")))?;
        array.as_any().downcast_ref::<T>().ok_or_else(|| {
            self.invalid(format!(
                "column {column} has unexpected type {}",
                array.data_type()
            ))
        })
    }

    fn check_no_nulls(&self, column: &str, array: &dyn Array) -> Result<()> {
        if array.null_count() > 0 {
            return Err(self.invalid(format!("column {column} must not contain nulls")));
        }
        Ok(())
    }
}
