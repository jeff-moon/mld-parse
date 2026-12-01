/// Maximum Response Code (specifies the maximum time allowed before
/// sending a responding report in MLDv2, RFC 3810 §5.1.3).
///
/// The actual time allowed, called the Maximum Response Delay, is
/// represented in units of milliseconds and is derived from the
/// Maximum Response Code as follows:
///
/// * If `Max Resp Code < 32768`: `Max Resp Delay = Max Resp Code`
/// * If `Max Resp Code >= 32768`: `Max Resp Code` represents a
///   floating-point value:
///
/// ```text
///  0 1 2 3 4 5 6 7 8 9 A B C D E F
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |1| exp |          mant         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// `Max Resp Delay = (mant | 0x1000) << (exp + 3)`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MaxResponseCode(pub u16);

impl MaxResponseCode {
    /// Returns the maximum response delay in milliseconds (converts raw value).
    #[inline]
    pub const fn as_millis(&self) -> u32 {
        if 0 != self.0 & 0x8000 {
            let exp = ((self.0 & 0x7000) >> 12) as u32;
            let mant = (self.0 & 0x0FFF) as u32;
            (mant | 0x1000) << (exp + 3)
        } else {
            self.0 as u32
        }
    }
}
