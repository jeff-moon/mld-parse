use super::{MulticastAddressRecordType, MulticastAddressRecordV2Header};
use crate::get_unchecked_be_u16;
use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

/// A zero-copy slice of a single MLDv2 Multicast Address Record (RFC 3810 §5.2.12).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MulticastAddressRecordV2Slice<'a> {
    /// The full record bytes (20-byte header + sources + aux data).
    slice: &'a [u8],
}

impl<'a> MulticastAddressRecordV2Slice<'a> {
    /// Creates a multicast address record slice from raw bytes.
    ///
    /// Validates that the slice is at least [`MulticastAddressRecordV2Header::LEN`]
    /// (20) bytes and contains enough data for the declared IPv6 source
    /// addresses (`num_of_sources * 16`) and auxiliary data (`aux_data_len * 4`).
    ///
    /// Returns a tuple of the record slice and the remaining bytes after this record.
    #[inline]
    pub fn from_slice(
        slice: &'a [u8],
    ) -> Result<(MulticastAddressRecordV2Slice<'a>, &'a [u8]), LenError> {
        if slice.len() < MulticastAddressRecordV2Header::LEN {
            return Err(LenError {
                required_len: MulticastAddressRecordV2Header::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::Icmpv6,
                layer_start_offset: 0,
            });
        }

        // SAFETY: length checked above to be >= 20.
        let aux_data_len = unsafe { *slice.get_unchecked(1) };
        let num_of_sources =
            u16::from_be_bytes(unsafe { [*slice.get_unchecked(2), *slice.get_unchecked(3)] });

        let record_len = MulticastAddressRecordV2Header::LEN
            + usize::from(num_of_sources) * 16
            + usize::from(aux_data_len) * 4;

        if slice.len() < record_len {
            return Err(LenError {
                required_len: record_len,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::Icmpv6,
                layer_start_offset: 0,
            });
        }

        Ok((
            MulticastAddressRecordV2Slice {
                slice: &slice[..record_len],
            },
            &slice[record_len..],
        ))
    }

    /// Decode the fixed header into a [`MulticastAddressRecordV2Header`].
    #[inline]
    pub fn header(&self) -> MulticastAddressRecordV2Header {
        let (header, _) = MulticastAddressRecordV2Header::from_slice(self.slice).unwrap();
        header
    }

    /// Returns the record type.
    #[inline]
    pub fn record_type(&self) -> MulticastAddressRecordType {
        // SAFETY: from_slice guarantees at least 20 bytes.
        MulticastAddressRecordType(unsafe { *self.slice.get_unchecked(0) })
    }

    /// Returns the auxiliary data length in units of 32-bit words.
    #[inline]
    pub fn aux_data_len(&self) -> u8 {
        // SAFETY: from_slice guarantees at least 20 bytes.
        unsafe { *self.slice.get_unchecked(1) }
    }

    /// Returns the number of IPv6 source addresses.
    #[inline]
    pub fn num_of_sources(&self) -> u16 {
        // SAFETY: from_slice guarantees at least 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// Returns the IPv6 multicast address.
    #[inline]
    pub fn multicast_address(&self) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&self.slice[4..20]);
        addr
    }

    /// Returns the raw IPv6 source address bytes (`num_of_sources * 16` bytes).
    #[inline]
    pub fn source_addrs_bytes(&self) -> &'a [u8] {
        let start = MulticastAddressRecordV2Header::LEN;
        let len = usize::from(self.num_of_sources()) * 16;
        // SAFETY: from_slice validated the total record length.
        unsafe { core::slice::from_raw_parts(self.slice.as_ptr().add(start), len) }
    }

    /// Returns an iterator over the IPv6 source addresses as `[u8; 16]` arrays.
    #[inline]
    pub fn source_addresses(&self) -> impl ExactSizeIterator<Item = [u8; 16]> + 'a {
        self.source_addrs_bytes().chunks_exact(16).map(|c| {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(c);
            addr
        })
    }

    /// Returns the auxiliary data bytes (`aux_data_len * 4` bytes).
    #[inline]
    pub fn aux_data(&self) -> &'a [u8] {
        let start = MulticastAddressRecordV2Header::LEN + usize::from(self.num_of_sources()) * 16;
        let len = usize::from(self.aux_data_len()) * 4;
        // SAFETY: from_slice validated the total record length.
        unsafe { core::slice::from_raw_parts(self.slice.as_ptr().add(start), len) }
    }

    /// Returns the full slice of this multicast address record.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// An iterator over MLDv2 multicast address record slices in a report payload.
#[derive(Clone, Debug)]
pub struct MulticastAddressRecordV2SliceIter<'a> {
    remaining: &'a [u8],
    count: u16,
}

impl<'a> MulticastAddressRecordV2SliceIter<'a> {
    /// Creates a new iterator over `count` multicast address records starting
    /// at the beginning of `slice`.
    #[inline]
    pub fn new(slice: &'a [u8], count: u16) -> MulticastAddressRecordV2SliceIter<'a> {
        MulticastAddressRecordV2SliceIter {
            remaining: slice,
            count,
        }
    }
}

impl<'a> Iterator for MulticastAddressRecordV2SliceIter<'a> {
    type Item = Result<MulticastAddressRecordV2Slice<'a>, LenError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.count == 0 {
            return None;
        }
        self.count -= 1;
        match MulticastAddressRecordV2Slice::from_slice(self.remaining) {
            Ok((record, rest)) => {
                self.remaining = rest;
                Some(Ok(record))
            }
            Err(e) => {
                self.count = 0;
                Some(Err(e))
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(usize::from(self.count)))
    }
}

impl core::iter::FusedIterator for MulticastAddressRecordV2SliceIter<'_> {}
