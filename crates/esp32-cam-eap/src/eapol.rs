//! IEEE 802.1X EAPOL and RFC 3748 EAP packet codecs.

use alloc::vec::Vec;

use crate::EapError;

/// IEEE 802.1X EAPOL EtherType (`0x888E`).
pub const EAPOL_ETHER_TYPE: u16 = 0x888E;

/// Default EAPOL protocol version (IEEE 802.1X-2001 / 2004).
pub const EAPOL_VERSION_1: u8 = 1;

/// IEEE 802.1X-2010 EAPOL protocol version.
pub const EAPOL_VERSION_2: u8 = 2;

/// EAPOL packet types (IEEE 802.1X Table 11-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EapolPacketType {
    EapPacket = 0,
    Start = 1,
    Logoff = 2,
    Key = 3,
    EncapsulatedAsfAlert = 4,
}

impl TryFrom<u8> for EapolPacketType {
    type Error = EapError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            0 => Ok(Self::EapPacket),
            1 => Ok(Self::Start),
            2 => Ok(Self::Logoff),
            3 => Ok(Self::Key),
            4 => Ok(Self::EncapsulatedAsfAlert),
            _ => Err(EapError::MalformedPacket),
        }
    }
}

/// Parsed EAPOL frame (without Ethernet header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EapolFrame<'a> {
    pub version: u8,
    pub packet_type: EapolPacketType,
    pub body: &'a [u8],
}

/// Parse an EAPOL frame from raw payload bytes (starting at the EAPOL version byte).
pub fn parse_eapol(frame: &[u8]) -> Result<EapolFrame<'_>, EapError> {
    if frame.len() < 4 {
        return Err(EapError::MalformedPacket);
    }
    let version = frame[0];
    let packet_type = EapolPacketType::try_from(frame[1])?;
    let body_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    let end = 4usize
        .checked_add(body_len)
        .ok_or(EapError::MalformedPacket)?;
    if frame.len() < end {
        return Err(EapError::MalformedPacket);
    }
    Ok(EapolFrame {
        version,
        packet_type,
        body: &frame[4..end],
    })
}

/// Build an EAPOL frame, returning an error if `body.len()` exceeds `u16::MAX`.
pub fn try_build_eapol(
    version: u8,
    packet_type: EapolPacketType,
    body: &[u8],
) -> Result<Vec<u8>, EapError> {
    let body_len = u16::try_from(body.len()).map_err(|_| EapError::MalformedPacket)?;
    let alloc_len = 4usize
        .checked_add(usize::from(body_len))
        .ok_or(EapError::MalformedPacket)?;
    let mut out = Vec::with_capacity(alloc_len);
    out.push(version);
    out.push(packet_type as u8);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Build an EAPOL frame, bounding allocation and payload length to `u16::MAX`.
pub fn build_eapol(version: u8, packet_type: EapolPacketType, body: &[u8]) -> Vec<u8> {
    let body_len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let capped_len = usize::from(body_len);
    let mut out = Vec::with_capacity(4 + capped_len);
    out.push(version);
    out.push(packet_type as u8);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&body[..capped_len]);
    out
}

/// Build an `EAPOL-Start` frame.
pub fn build_eapol_start() -> Vec<u8> {
    build_eapol(EAPOL_VERSION_1, EapolPacketType::Start, &[])
}

/// RFC 3748 EAP packet codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EapCode {
    Request = 1,
    Response = 2,
    Success = 3,
    Failure = 4,
}

impl TryFrom<u8> for EapCode {
    type Error = EapError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            1 => Ok(Self::Request),
            2 => Ok(Self::Response),
            3 => Ok(Self::Success),
            4 => Ok(Self::Failure),
            _ => Err(EapError::MalformedPacket),
        }
    }
}

/// RFC 3748 / IANA EAP method types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapType {
    Identity,
    Notification,
    Nak,
    Md5Challenge,
    EapTls,
    EapTtls,
    Peap,
    MschapV2,
    Other(u8),
}

impl From<u8> for EapType {
    fn from(val: u8) -> Self {
        match val {
            1 => Self::Identity,
            2 => Self::Notification,
            3 => Self::Nak,
            4 => Self::Md5Challenge,
            13 => Self::EapTls,
            21 => Self::EapTtls,
            25 => Self::Peap,
            26 => Self::MschapV2,
            other => Self::Other(other),
        }
    }
}

impl From<EapType> for u8 {
    fn from(val: EapType) -> Self {
        match val {
            EapType::Identity => 1,
            EapType::Notification => 2,
            EapType::Nak => 3,
            EapType::Md5Challenge => 4,
            EapType::EapTls => 13,
            EapType::EapTtls => 21,
            EapType::Peap => 25,
            EapType::MschapV2 => 26,
            EapType::Other(v) => v,
        }
    }
}

/// Parsed RFC 3748 EAP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EapPacket<'a> {
    pub code: EapCode,
    pub identifier: u8,
    pub eap_type: Option<EapType>,
    pub data: &'a [u8],
}

/// Parse an EAP packet from raw bytes.
pub fn parse_eap(raw: &[u8]) -> Result<EapPacket<'_>, EapError> {
    if raw.len() < 4 {
        return Err(EapError::MalformedPacket);
    }
    let code = EapCode::try_from(raw[0])?;
    let identifier = raw[1];
    let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if len < 4 || raw.len() < len {
        return Err(EapError::MalformedPacket);
    }
    match code {
        EapCode::Success | EapCode::Failure => Ok(EapPacket {
            code,
            identifier,
            eap_type: None,
            data: &raw[4..len],
        }),
        EapCode::Request | EapCode::Response => {
            if len < 5 {
                return Err(EapError::MalformedPacket);
            }
            let eap_type = EapType::from(raw[4]);
            Ok(EapPacket {
                code,
                identifier,
                eap_type: Some(eap_type),
                data: &raw[5..len],
            })
        }
    }
}

/// Build an EAP packet, returning an error if total wire length exceeds `u16::MAX`.
pub fn try_build_eap(
    code: EapCode,
    identifier: u8,
    eap_type: Option<EapType>,
    data: &[u8],
) -> Result<Vec<u8>, EapError> {
    let hdr_len = 4usize + usize::from(eap_type.is_some());
    let total_len = hdr_len
        .checked_add(data.len())
        .ok_or(EapError::MalformedPacket)?;
    let len_u16 = u16::try_from(total_len).map_err(|_| EapError::MalformedPacket)?;
    let mut out = Vec::with_capacity(usize::from(len_u16));
    out.push(code as u8);
    out.push(identifier);
    out.extend_from_slice(&len_u16.to_be_bytes());
    if let Some(ty) = eap_type {
        out.push(u8::from(ty));
    }
    out.extend_from_slice(data);
    Ok(out)
}

/// Build an EAP packet, bounding allocation and payload length to `u16::MAX`.
pub fn build_eap(code: EapCode, identifier: u8, eap_type: Option<EapType>, data: &[u8]) -> Vec<u8> {
    let hdr_len = 4usize + usize::from(eap_type.is_some());
    let max_data = usize::from(u16::MAX) - hdr_len;
    let data_len = data.len().min(max_data);
    let total_len = hdr_len + data_len;
    let len_u16 = total_len as u16;
    let mut out = Vec::with_capacity(usize::from(len_u16));
    out.push(code as u8);
    out.push(identifier);
    out.extend_from_slice(&len_u16.to_be_bytes());
    if let Some(ty) = eap_type {
        out.push(u8::from(ty));
    }
    out.extend_from_slice(&data[..data_len]);
    out
}

/// Build an `EAP-Response/Identity` packet.
pub fn build_eap_identity_response(identifier: u8, identity: &[u8]) -> Vec<u8> {
    build_eap(
        EapCode::Response,
        identifier,
        Some(EapType::Identity),
        identity,
    )
}

/// Build an `EAP-Response/Nak` packet proposing `desired_type`.
pub fn build_eap_nak(identifier: u8, desired_type: EapType) -> Vec<u8> {
    build_eap(
        EapCode::Response,
        identifier,
        Some(EapType::Nak),
        &[u8::from(desired_type)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn try_build_rejects_oversized_payloads() {
        let oversized = vec![0xAAu8; usize::from(u16::MAX) + 1];
        assert_eq!(
            try_build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &oversized),
            Err(EapError::MalformedPacket)
        );
        assert_eq!(
            try_build_eap(EapCode::Response, 1, Some(EapType::Identity), &oversized),
            Err(EapError::MalformedPacket)
        );
    }

    #[test]
    fn build_caps_capacity_without_over_allocation() {
        let oversized = vec![0xBBu8; usize::from(u16::MAX) + 64];
        let eapol = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &oversized);
        assert_eq!(eapol.len(), 4 + usize::from(u16::MAX));
        assert!(eapol.capacity() < oversized.len());

        let eap = build_eap(EapCode::Response, 2, Some(EapType::Identity), &oversized);
        assert_eq!(eap.len(), usize::from(u16::MAX));
        assert!(eap.capacity() < oversized.len());
    }
}
