use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::MapEError;
use crate::map::rule::{MapRule, PortParams};

// DHCPv6 message types
const MSG_ADVERTISE: u8 = 2;
const MSG_REPLY: u8 = 7;

// DHCPv6 option codes
const OPTION_AFTR_NAME: u16 = 64;
const OPTION_S46_RULE: u16 = 89;
const OPTION_S46_BR: u16 = 90;
const OPTION_S46_PORTPARAMS: u16 = 93;
const OPTION_S46_CONT_MAPE: u16 = 94;

/// Parse DHCPv6 payload bytes and extract a list of MapRule from OPTION_S46_CONT_MAPE.
///
/// Returns:
/// - `Ok(None)` if the message type is not Advertise(2) or Reply(7)
/// - `Ok(None)` if no OPTION_S46_CONT_MAPE is present
/// - `Ok(Some(rules))` if rules were successfully parsed
/// - `Err(MapEError::MissingBrAddress)` if OPTION_S46_BR is absent inside CONT_MAPE
/// - `Err(MapEError::InvalidMapRule)` if OPTION_S46_RULE is truncated or PORTPARAMS contain invalid values
pub fn parse_mape_option(payload: &[u8]) -> Result<Option<Vec<MapRule>>, MapEError> {
    if payload.len() < 4 {
        return Ok(None);
    }

    let msg_type = payload[0];
    if msg_type != MSG_ADVERTISE && msg_type != MSG_REPLY {
        return Ok(None);
    }

    // Skip 1-byte message type + 3-byte transaction ID
    let options = &payload[4..];
    let cont_mape_data = find_option(options, OPTION_S46_CONT_MAPE);

    let Some(cont_mape_data) = cont_mape_data else {
        return Ok(None);
    };

    // Parse sub-options inside CONT_MAPE
    let mut rules: Vec<MapRule> = Vec::new();
    let mut br_addr: Option<Ipv6Addr> = None;

    let mut pos = 0;
    while pos + 4 <= cont_mape_data.len() {
        let code = u16::from_be_bytes([cont_mape_data[pos], cont_mape_data[pos + 1]]);
        let len = u16::from_be_bytes([cont_mape_data[pos + 2], cont_mape_data[pos + 3]]) as usize;
        pos += 4;

        if pos + len > cont_mape_data.len() {
            break;
        }

        let data = &cont_mape_data[pos..pos + len];

        match code {
            OPTION_S46_RULE => {
                let rule = parse_s46_rule(data)?;
                rules.push(rule);
            }
            OPTION_S46_BR if br_addr.is_none() && data.len() >= 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[..16]);
                br_addr = Some(Ipv6Addr::from(octets));
            }
            _ => {}
        }

        pos += len;
    }

    let br_addr = br_addr.ok_or(MapEError::MissingBrAddress)?;

    if rules.is_empty() {
        return Ok(None);
    }

    for rule in &mut rules {
        rule.br_addr = br_addr;
    }

    Ok(Some(rules))
}

/// Parse DHCPv6 payload bytes and extract the AFTR FQDN from `OPTION_AFTR_NAME` (RFC 6334, code 64).
///
/// Returns:
/// - `Ok(None)` if the message type is not Advertise(2) or Reply(7)
/// - `Ok(None)` if no `OPTION_AFTR_NAME` is present
/// - `Ok(Some(fqdn))` if an AFTR FQDN was successfully decoded (lowercase, without trailing dot)
/// - `Err(MapEError::InvalidAftrName)` if the DNS wire-format FQDN is malformed
pub fn parse_aftr_name_option(payload: &[u8]) -> Result<Option<String>, MapEError> {
    if payload.len() < 4 {
        return Ok(None);
    }

    let msg_type = payload[0];
    if msg_type != MSG_ADVERTISE && msg_type != MSG_REPLY {
        return Ok(None);
    }

    let options = &payload[4..];
    let Some(aftr_data) = find_option(options, OPTION_AFTR_NAME) else {
        return Ok(None);
    };

    decode_dns_wire_fqdn(aftr_data).map(Some)
}

/// Decode a single uncompressed DNS wire-format FQDN (RFC 1035 Section 3.1 / RFC 6334 Section 3).
fn decode_dns_wire_fqdn(data: &[u8]) -> Result<String, MapEError> {
    if data.is_empty() {
        return Err(MapEError::InvalidAftrName(
            "OPTION_AFTR_NAME is empty".to_string(),
        ));
    }
    if data.len() > 255 {
        return Err(MapEError::InvalidAftrName(format!(
            "OPTION_AFTR_NAME exceeds 255 bytes ({} bytes)",
            data.len()
        )));
    }

    let mut labels: Vec<String> = Vec::new();
    let mut pos = 0usize;
    let mut terminated = false;

    while pos < data.len() {
        let len = data[pos];
        pos += 1;

        if len == 0 {
            terminated = true;
            if pos != data.len() {
                return Err(MapEError::InvalidAftrName(
                    "OPTION_AFTR_NAME has trailing bytes after root label".to_string(),
                ));
            }
            break;
        }

        // RFC 8415 Section 10 / RFC 6334 Section 3: DNS compression pointers are forbidden.
        if (len & 0xc0) != 0 {
            return Err(MapEError::InvalidAftrName(format!(
                "OPTION_AFTR_NAME contains invalid label length / compression pointer: 0x{len:02x}"
            )));
        }

        let label_len = len as usize;
        if pos + label_len > data.len() {
            return Err(MapEError::InvalidAftrName(
                "OPTION_AFTR_NAME label is truncated".to_string(),
            ));
        }

        let label_bytes = &data[pos..pos + label_len];
        pos += label_len;

        let label = std::str::from_utf8(label_bytes).map_err(|_| {
            MapEError::InvalidAftrName("OPTION_AFTR_NAME contains non-UTF-8 bytes".to_string())
        })?;
        labels.push(label.to_ascii_lowercase());
    }

    if !terminated {
        return Err(MapEError::InvalidAftrName(
            "OPTION_AFTR_NAME missing terminating root label (0x00)".to_string(),
        ));
    }
    if labels.is_empty() {
        return Err(MapEError::InvalidAftrName(
            "OPTION_AFTR_NAME contains only root label".to_string(),
        ));
    }

    let fqdn = labels.join(".");
    crate::config::validate_fqdn(&fqdn, "OPTION_AFTR_NAME")
        .map_err(|e| MapEError::InvalidAftrName(e.to_string()))?;

    Ok(fqdn)
}

/// Search for an option with the given code in the options slice.
/// Options are TLV: 2-byte code (big-endian), 2-byte length (big-endian), variable data.
fn find_option(options: &[u8], target_code: u16) -> Option<&[u8]> {
    let mut pos = 0;
    while pos + 4 <= options.len() {
        let code = u16::from_be_bytes([options[pos], options[pos + 1]]);
        let len = u16::from_be_bytes([options[pos + 2], options[pos + 3]]) as usize;
        pos += 4;

        if pos + len > options.len() {
            break;
        }

        if code == target_code {
            return Some(&options[pos..pos + len]);
        }

        pos += len;
    }
    None
}

/// Parse OPTION_S46_RULE data bytes into a MapRule.
/// Layout:
///   1 byte: flags (bit0 = FMR)
///   1 byte: ea_len
///   1 byte: prefix4_len
///   4 bytes: ipv4_prefix
///   1 byte: ipv6_prefix_len
///   ceil(ipv6_prefix_len / 8) bytes: ipv6_prefix (padded to 16 bytes with zeros)
///   then: sub-options (may include OPTION_S46_PORTPARAMS)
fn parse_s46_rule(data: &[u8]) -> Result<MapRule, MapEError> {
    if data.len() < 8 {
        return Err(MapEError::InvalidMapRule("S46_RULE too short".to_string()));
    }

    let flags = data[0];
    let is_fmr = (flags & 0x01) != 0;
    let ea_len = data[1];
    let prefix4_len = data[2];

    if prefix4_len > 32 {
        return Err(MapEError::InvalidMapRule(format!(
            "S46_RULE prefix4_len out of range: {prefix4_len}"
        )));
    }
    if ea_len > 48 {
        return Err(MapEError::InvalidMapRule(format!(
            "S46_RULE ea_len out of range: {ea_len}"
        )));
    }

    let ipv4_prefix = Ipv4Addr::new(data[3], data[4], data[5], data[6]);

    let ipv6_prefix_len = data[7];
    if ipv6_prefix_len > 128 {
        return Err(MapEError::InvalidMapRule(format!(
            "S46_RULE ipv6_prefix_len out of range: {ipv6_prefix_len}"
        )));
    }
    if u16::from(ipv6_prefix_len) + u16::from(ea_len) > 128 {
        return Err(MapEError::InvalidMapRule(format!(
            "S46_RULE ipv6_prefix_len + ea_len > 128: {ipv6_prefix_len} + {ea_len}"
        )));
    }

    let ipv6_bytes_needed = (ipv6_prefix_len as usize).div_ceil(8);

    if data.len() < 8 + ipv6_bytes_needed {
        return Err(MapEError::InvalidMapRule(
            "S46_RULE IPv6 prefix truncated".to_string(),
        ));
    }

    let mut ipv6_octets = [0u8; 16];
    ipv6_octets[..ipv6_bytes_needed].copy_from_slice(&data[8..8 + ipv6_bytes_needed]);
    // プレフィックス長が 8 の倍数でない場合、最終バイトの余剰下位ビットをゼロマスクする
    let rem = ipv6_prefix_len % 8;
    if rem != 0 && ipv6_bytes_needed > 0 {
        ipv6_octets[ipv6_bytes_needed - 1] &= !0u8 << (8 - rem);
    }
    let ipv6_prefix = Ipv6Addr::from(ipv6_octets);

    // Parse sub-options after the fixed prefix fields
    let sub_options_start = 8 + ipv6_bytes_needed;
    let sub_options = &data[sub_options_start..];

    let ipv4_suffix_len = 32 - prefix4_len;
    let ea_psid_len = ea_len.saturating_sub(ipv4_suffix_len);

    let port_params = if let Some(pp_data) = find_option(sub_options, OPTION_S46_PORTPARAMS) {
        parse_portparams(pp_data, ea_psid_len)?
    } else {
        // RFC 7597 Section 5.1 / RFC 7598 Section 4.4:
        // OPTION_S46_PORTPARAMS 省略時は EA-bits から psid_len を導出し、
        // ポート共有あり（psid_len > 0）ならデフォルト offset = 6、共有なしなら offset = 0。
        let psid_offset = if ea_psid_len > 0 { 6 } else { 0 };
        if u16::from(psid_offset) + u16::from(ea_psid_len) >= 16 {
            return Err(MapEError::InvalidMapRule(format!(
                "derived psid_offset + psid_len >= 16 ({psid_offset} + {ea_psid_len})"
            )));
        }
        PortParams {
            psid_offset,
            psid_len: ea_psid_len,
            psid: None,
        }
    };

    Ok(MapRule {
        ipv4_prefix,
        prefix4_len,
        ipv6_prefix,
        prefix6_len: ipv6_prefix_len,
        ea_len,
        port_params,
        // br_addr will be set after parsing OPTION_S46_BR
        br_addr: Ipv6Addr::UNSPECIFIED,
        is_fmr,
    })
}

/// Parse OPTION_S46_PORTPARAMS data (4 bytes, RFC 7598 Section 4.5).
/// Byte 0: offset (a-bits)
/// Byte 1: PSID-len (k). 0 の場合は PSID 欄を無視し EA-bits から導出する（RFC 7598 Section 4.5）。
/// Bytes 2-3: PSID left-aligned (>> (16 - psid_len) to right-align)
fn parse_portparams(data: &[u8], ea_psid_len: u8) -> Result<PortParams, MapEError> {
    if data.len() != 4 {
        return Err(MapEError::InvalidMapRule(format!(
            "PORTPARAMS must be 4 bytes, got {}",
            data.len()
        )));
    }

    let psid_offset = data[0];
    let raw_psid_len = data[1];

    let (psid_len, psid) = if raw_psid_len == 0 {
        (ea_psid_len, None)
    } else {
        if raw_psid_len > 16 {
            return Err(MapEError::InvalidMapRule(format!(
                "PORTPARAMS psid_len out of range: {raw_psid_len}"
            )));
        }
        let raw_psid = u16::from_be_bytes([data[2], data[3]]);
        (raw_psid_len, Some(raw_psid >> (16 - raw_psid_len)))
    };

    if u16::from(psid_offset) + u16::from(psid_len) >= 16 {
        return Err(MapEError::InvalidMapRule(
            "psid_offset + psid_len >= 16".to_string(),
        ));
    }

    Ok(PortParams {
        psid_offset,
        psid_len,
        psid,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    // Valid DHCPv6 Reply with 1 MAP rule + PORTPARAMS + BR
    // Packet layout (bytes):
    // 07 11 22 33 - Reply header
    // 00 5e 00 30 - OPTION_S46_CONT_MAPE (code=94, length=48)
    //   00 59 00 18 - OPTION_S46_RULE (code=89, length=24)
    //     01 - flags (FMR=true)
    //     10 - ea_len=16
    //     0f - prefix4_len=15
    //     6a 49 00 00 - ipv4_prefix=106.73.0.0
    //     40 - ipv6_prefix_len=64
    //     24 04 92 00 02 25 01 00 - ipv6_prefix=2404:9200:225:100::
    //     00 5d 00 04 - OPTION_S46_PORTPARAMS (code=93, length=4)
    //       04 - offset=4
    //       08 - psid_len=8
    //       00 00 - psid=0 (left-aligned)
    //   00 5a 00 10 - OPTION_S46_BR (code=90, length=16)
    //     24 04 92 00 02 25 01 00 00 00 00 00 00 00 00 64 - BR=2404:9200:225:100::64
    const VALID_REPLY: &[u8] = &[
        0x07, 0x11, 0x22, 0x33, 0x00, 0x5e, 0x00, 0x30, 0x00, 0x59, 0x00, 0x18, 0x01, 0x10, 0x0f,
        0x6a, 0x49, 0x00, 0x00, 0x40, 0x24, 0x04, 0x92, 0x00, 0x02, 0x25, 0x01, 0x00, 0x00, 0x5d,
        0x00, 0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x10, 0x24, 0x04, 0x92, 0x00, 0x02,
        0x25, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64,
    ];

    #[test]
    fn test_parse_valid_reply() {
        let result = parse_mape_option(VALID_REPLY).unwrap();
        assert!(result.is_some());
        let rules = result.unwrap();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.ipv4_prefix, Ipv4Addr::new(106, 73, 0, 0));
        assert_eq!(rule.prefix4_len, 15);
        assert_eq!(rule.ea_len, 16);
        assert_eq!(
            rule.ipv6_prefix,
            "2404:9200:225:100::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(rule.prefix6_len, 64);
        assert_eq!(rule.port_params.psid_offset, 4);
        assert_eq!(rule.port_params.psid_len, 8);
        assert_eq!(rule.port_params.psid, Some(0));
        assert_eq!(
            rule.br_addr,
            "2404:9200:225:100::64".parse::<Ipv6Addr>().unwrap()
        );
        assert!(rule.is_fmr);
    }

    #[test]
    fn test_parse_advertise() {
        let mut packet = VALID_REPLY.to_vec();
        packet[0] = 0x02; // Advertise
        let result = parse_mape_option(&packet).unwrap();
        assert!(result.is_some());
        let rules = result.unwrap();
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn test_ignore_solicit() {
        let mut packet = VALID_REPLY.to_vec();
        packet[0] = 0x01; // Solicit
        let result = parse_mape_option(&packet).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_no_mape_option() {
        // Reply with just the header (no options)
        let packet = &[0x07u8, 0x11, 0x22, 0x33];
        let result = parse_mape_option(packet).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_missing_br() {
        // Same as VALID_REPLY but without the OPTION_S46_BR bytes.
        // CONT_MAPE starts at byte 4. The total length in the header says 0x30=48.
        // OPTION_S46_RULE occupies 4 + 24 = 28 bytes.
        // We truncate CONT_MAPE to only include the RULE (no BR):
        // Rewrite length of CONT_MAPE to 28 (0x1c) and truncate after the rule.
        let mut packet = VALID_REPLY.to_vec();
        // CONT_MAPE length is at bytes 6-7; set to 28 (0x00 0x1c)
        packet[6] = 0x00;
        packet[7] = 0x1c;
        // Truncate to header(4) + CONT_MAPE header(4) + RULE(4+24)
        packet.truncate(4 + 4 + 4 + 24);
        let result = parse_mape_option(&packet);
        assert!(matches!(result, Err(MapEError::MissingBrAddress)));
    }

    #[test]
    fn test_invalid_portparams() {
        // PORTPARAMS with psid_offset=8, psid_len=8 → sum=16 ≥ 16 → InvalidMapRule
        // In VALID_REPLY, PORTPARAMS data byte is at offset:
        // header(4) + CONT_MAPE_hdr(4) + RULE_hdr(4) + flags/ea/prefix4(3) + ipv4(4) + ipv6len(1) + ipv6(8) = 28
        // then PORTPARAMS_hdr(4) then data byte at 32
        // Actually let's compute carefully:
        // 0..3: msg hdr
        // 4..7: CONT_MAPE header
        // 8..11: RULE header
        // 12: flags
        // 13: ea_len
        // 14: prefix4_len
        // 15..18: ipv4_prefix
        // 19: ipv6_prefix_len (=64)
        // 20..27: ipv6_prefix (8 bytes for /64)
        // 28..31: PORTPARAMS header
        // 32: PORTPARAMS offset
        // 33: PORTPARAMS psid_len
        // 34..35: PSID
        let mut packet = VALID_REPLY.to_vec();
        packet[32] = 0x08; // offset=8, psid_len=8 → 8+8=16 ≥ 16
        let result = parse_mape_option(&packet);
        assert!(matches!(result, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_no_portparams() {
        // Build VALID_REPLY without PORTPARAMS inside the RULE.
        // Original RULE data (24 bytes):
        //   01 10 0f 6a 49 00 00 40 24 04 92 00 02 25 01 00 00 5d 00 04 04 08 00 00
        // Without PORTPARAMS = first 16 bytes (flags + ea + prefix4 + ipv4 + prefix6len + ipv6prefix):
        //   01 10 0f 6a 49 00 00 40 24 04 92 00 02 25 01 00
        // New RULE length = 16 (0x10), new CONT_MAPE length = 4+16+4+16 = 40 (0x28)
        let new_rule_data: &[u8] = &[
            0x01, 0x10, 0x0f, 0x6a, 0x49, 0x00, 0x00, 0x40, 0x24, 0x04, 0x92, 0x00, 0x02, 0x25,
            0x01, 0x00,
        ];
        let br_data: &[u8] = &[
            0x24, 0x04, 0x92, 0x00, 0x02, 0x25, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x64,
        ];
        let rule_len = new_rule_data.len() as u16;
        let br_len = br_data.len() as u16;
        let cont_mape_len = 4 + rule_len + 4 + br_len; // rule_hdr + rule + br_hdr + br

        let mut packet: Vec<u8> = Vec::new();
        // DHCPv6 Reply header
        packet.extend_from_slice(&[0x07, 0x11, 0x22, 0x33]);
        // CONT_MAPE header
        packet.extend_from_slice(&[0x00, 0x5e]);
        packet.extend_from_slice(&cont_mape_len.to_be_bytes());
        // RULE header
        packet.extend_from_slice(&[0x00, 0x59]);
        packet.extend_from_slice(&rule_len.to_be_bytes());
        // RULE data
        packet.extend_from_slice(new_rule_data);
        // BR header
        packet.extend_from_slice(&[0x00, 0x5a]);
        packet.extend_from_slice(&br_len.to_be_bytes());
        // BR data
        packet.extend_from_slice(br_data);

        let result = parse_mape_option(&packet).unwrap();
        assert!(result.is_some());
        let rules = result.unwrap();
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.port_params.psid_offset, 0);
        assert_eq!(rule.port_params.psid_len, 0);
        assert_eq!(rule.port_params.psid, None);
    }

    fn build_reply(rule_data: &[u8]) -> Vec<u8> {
        let br_data: &[u8] = &[
            0x24, 0x04, 0x92, 0x00, 0x02, 0x25, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x64,
        ];
        let rule_len = rule_data.len() as u16;
        let br_len = br_data.len() as u16;
        let cont_mape_len = 4 + rule_len + 4 + br_len;

        let mut packet = Vec::new();
        packet.extend_from_slice(&[0x07, 0x11, 0x22, 0x33]);
        packet.extend_from_slice(&[0x00, 0x5e]);
        packet.extend_from_slice(&cont_mape_len.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x59]);
        packet.extend_from_slice(&rule_len.to_be_bytes());
        packet.extend_from_slice(rule_data);
        packet.extend_from_slice(&[0x00, 0x5a]);
        packet.extend_from_slice(&br_len.to_be_bytes());
        packet.extend_from_slice(br_data);
        packet
    }

    #[test]
    fn test_no_portparams_derives_psid_len_and_default_offset_6() {
        // OCN VC 相当: ea_len=20, prefix4_len=18 → ipv4_suffix=14, psid_len=6, default offset=6
        // ipv6_prefix_len=38 → 5 bytes
        let rule_data: &[u8] = &[
            0x00, 20, 18, 0xc0, 0x00, 0x02, 0x00, 38, 0x20, 0x01, 0x0d, 0xb8, 0x00,
        ];
        let packet = build_reply(rule_data);
        let rules = parse_mape_option(&packet).unwrap().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].port_params.psid_offset, 6);
        assert_eq!(rules[0].port_params.psid_len, 6);
        assert_eq!(rules[0].port_params.psid, None);
    }

    #[test]
    fn test_portparams_psid_len_zero_derives_from_ea_bits() {
        // RFC 7598 Section 4.5: offset=4, PSID-len=0 → PSID-len は EA-bits から導出し psid=None
        // ea_len=25, prefix4_len=15 → ipv4_suffix=17, ea_psid_len=8
        let mut rule_data = vec![
            0x00, 25, 15, 0x0e, 0x0a, 0x00, 0x00, 31, 0x24, 0x0b, 0x02, 0x50,
        ];
        // OPTION_S46_PORTPARAMS (code=93, len=4): offset=4, psid_len=0, psid=0xffff (無視される)
        rule_data.extend_from_slice(&[0x00, 0x5d, 0x00, 0x04, 0x04, 0x00, 0xff, 0xff]);
        let packet = build_reply(&rule_data);
        let rules = parse_mape_option(&packet).unwrap().unwrap();
        assert_eq!(rules[0].port_params.psid_offset, 4);
        assert_eq!(rules[0].port_params.psid_len, 8);
        assert_eq!(rules[0].port_params.psid, None);
    }

    #[test]
    fn test_invalid_ipv6_prefix_len_does_not_panic() {
        for bad_len in [129u8, 255u8] {
            let mut rule_data = vec![0x00, 0, 16, 192, 0, 2, 0, bad_len];
            rule_data.extend_from_slice(&[0u8; 32]);
            let packet = build_reply(&rule_data);
            let result = parse_mape_option(&packet);
            assert!(
                matches!(result, Err(MapEError::InvalidMapRule(_))),
                "expected InvalidMapRule for ipv6_prefix_len={bad_len}"
            );
        }
    }

    #[test]
    fn test_invalid_prefix4_len_rejected() {
        let rule_data: &[u8] = &[0x00, 16, 33, 192, 0, 2, 0, 32, 0x20, 0x01, 0x0d, 0xb8];
        let packet = build_reply(rule_data);
        let result = parse_mape_option(&packet);
        assert!(matches!(result, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_ipv6_prefix_trailing_bits_are_zero_masked() {
        // ipv6_prefix_len=31 (4 bytes). 4バイト目の最下位ビット（bit0）は余剰ビットなのでマスクされる
        let rule_data: &[u8] = &[0x00, 16, 16, 192, 0, 2, 0, 31, 0x24, 0x0b, 0x02, 0x51];
        let packet = build_reply(rule_data);
        let rules = parse_mape_option(&packet).unwrap().unwrap();
        assert_eq!(
            rules[0].ipv6_prefix,
            "240b:250::".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn test_cont_mape_without_rules_returns_none() {
        let br_data: &[u8] = &[
            0x24, 0x04, 0x92, 0x00, 0x02, 0x25, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x64,
        ];
        let cont_mape_len = (4 + br_data.len()) as u16;
        let mut packet = vec![0x07, 0x11, 0x22, 0x33, 0x00, 0x5e];
        packet.extend_from_slice(&cont_mape_len.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x5a, 0x00, 0x10]);
        packet.extend_from_slice(br_data);
        assert_eq!(parse_mape_option(&packet).unwrap(), None);
    }

    // --- OPTION_AFTR_NAME (RFC 6334) テスト ---

    fn build_aftr_packet(msg_type: u8, option_data: &[u8]) -> Vec<u8> {
        let mut packet = vec![msg_type, 0xaa, 0xbb, 0xcc];
        packet.extend_from_slice(&OPTION_AFTR_NAME.to_be_bytes());
        packet.extend_from_slice(&(option_data.len() as u16).to_be_bytes());
        packet.extend_from_slice(option_data);
        packet
    }

    #[test]
    fn test_parse_aftr_name_valid_reply_and_advertise() {
        // "gw.transix.jp" in DNS wire format: \x02gw\x07transix\x02jp\x00
        let wire = b"\x02GW\x07Transix\x02JP\x00";
        let reply = build_aftr_packet(MSG_REPLY, wire);
        assert_eq!(
            parse_aftr_name_option(&reply).unwrap(),
            Some("gw.transix.jp".to_string())
        );

        let advertise = build_aftr_packet(MSG_ADVERTISE, wire);
        assert_eq!(
            parse_aftr_name_option(&advertise).unwrap(),
            Some("gw.transix.jp".to_string())
        );

        // Solicit (1) is ignored
        let solicit = build_aftr_packet(1, wire);
        assert_eq!(parse_aftr_name_option(&solicit).unwrap(), None);
    }

    #[test]
    fn test_parse_aftr_name_absent_returns_none() {
        let packet = &[MSG_REPLY, 0x11, 0x22, 0x33];
        assert_eq!(parse_aftr_name_option(packet).unwrap(), None);
        assert_eq!(parse_aftr_name_option(VALID_REPLY).unwrap(), None);
    }

    #[test]
    fn test_parse_aftr_name_rejects_malformed() {
        // Empty option
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"")),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Root label only
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"\x00")),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Missing root terminator
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"\x02gw\x02jp")),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Truncated label
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"\x07trans")),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Compression pointer (0xc0 0x0c)
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"\x02gw\xc0\x0c")),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Trailing bytes after root label (multiple FQDNs not allowed)
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(
                MSG_REPLY,
                b"\x02gw\x02jp\x00\x02gw\x02jp\x00"
            )),
            Err(MapEError::InvalidAftrName(_))
        ));
        // Invalid hostname characters
        assert!(matches!(
            parse_aftr_name_option(&build_aftr_packet(MSG_REPLY, b"\x04-bad\x02jp\x00")),
            Err(MapEError::InvalidAftrName(_))
        ));
    }
}
