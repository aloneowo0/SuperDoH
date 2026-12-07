use core::net::IpAddr;
use domain::base::iana::{ExtendedErrorCode, OptionCode};
use domain::base::opt::cookie::ServerCookie;
use domain::base::opt::{
    ClientSubnet, ComposeOptData, Cookie, ExtendedError, Opt, Padding, TcpKeepalive, UnknownOptData,
};
use octseq::parse::Parser;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct OptData {
    #[serde(default)]
    pub options: Vec<EdnsOption>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Ecs {
    pub address: String,
    pub source_prefix: u8,
    #[serde(default)]
    pub scope_prefix: u8,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Ede {
    pub code: u16,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct EdnsCookie {
    pub client: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Keepalive {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u16>,
}

pub fn decode_ecs(bytes: &[u8]) -> Result<Ecs, String> {
    let mut parser = Parser::from_ref(&bytes);
    let ecs = ClientSubnet::parse(&mut parser).map_err(|e| e.to_string())?;
    if parser.remaining() != 0 {
        return Err("trailing bytes in ECS".into());
    }
    let width = if ecs.addr().is_ipv4() { 32 } else { 128 };
    if ecs.source_prefix_len() > width || ecs.scope_prefix_len() > width {
        return Err("ECS prefix exceeds address width".into());
    }
    Ok(Ecs {
        address: ecs.addr().to_string(),
        source_prefix: ecs.source_prefix_len(),
        scope_prefix: ecs.scope_prefix_len(),
    })
}

pub fn encode_ecs(value: Ecs) -> Result<Vec<u8>, String> {
    let addr: IpAddr = value
        .address
        .parse()
        .map_err(|_| "invalid ECS IP address")?;
    let width = if addr.is_ipv4() { 32 } else { 128 };
    if value.source_prefix > width || value.scope_prefix > width {
        return Err("ECS prefix exceeds address width".into());
    }
    let ecs = ClientSubnet::new(value.source_prefix, value.scope_prefix, addr);
    let mut out = Vec::with_capacity(4 + usize::from(value.source_prefix).div_ceil(8));
    let _ = ecs.compose_option(&mut out);
    Ok(out)
}

pub fn decode_ede(bytes: &[u8]) -> Result<Ede, String> {
    if bytes.len() > u16::MAX as usize {
        return Err("EDNS EDE exceeds 65535 bytes".into());
    }
    let mut parser = Parser::from_ref(&bytes);
    let ede = ExtendedError::<&[u8]>::parse(&mut parser).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(ede.text_slice().unwrap_or_default())
        .map_err(|_| "invalid UTF-8 in EDE text")?;
    Ok(Ede {
        code: ede.code().to_int(),
        text: text.into(),
    })
}

pub fn encode_ede(value: Ede) -> Result<Vec<u8>, String> {
    let ede = ExtendedError::<Vec<u8>>::new_with_str(
        ExtendedErrorCode::from_int(value.code),
        &value.text,
    )
    .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(2 + value.text.len());
    let _ = ede.compose_option(&mut out);
    Ok(out)
}

pub fn decode_cookie(bytes: &[u8]) -> Result<EdnsCookie, String> {
    let mut parser = Parser::from_ref(&bytes);
    let cookie = Cookie::parse(&mut parser).map_err(|e| e.to_string())?;
    if parser.remaining() != 0 {
        return Err("trailing bytes in EDNS Cookie".into());
    }
    Ok(EdnsCookie {
        client: cookie.client().as_ref().to_vec(),
        server: cookie.server().map(|s| s.as_ref().to_vec()),
    })
}

pub fn encode_cookie(value: EdnsCookie) -> Result<Vec<u8>, String> {
    let client: [u8; 8] = value
        .client
        .as_slice()
        .try_into()
        .map_err(|_| "EDNS client cookie must be exactly 8 bytes")?;
    let cookie = match value.server {
        None => Cookie::new(client.into(), None),
        Some(server) => {
            if server.len() < 8 || server.len() > 32 {
                return Err("EDNS server cookie must be 8..=32 bytes".into());
            }
            Cookie::new(client.into(), Some(ServerCookie::from_octets(&server)))
        }
    };
    let mut out = Vec::with_capacity(cookie.compose_len() as usize);
    let _ = cookie.compose_option(&mut out);
    Ok(out)
}

pub fn decode_keepalive(bytes: &[u8]) -> Result<Keepalive, String> {
    let mut parser = Parser::from_ref(&bytes);
    let ka = TcpKeepalive::parse(&mut parser).map_err(|e| e.to_string())?;
    if parser.remaining() != 0 {
        return Err("trailing bytes in EDNS TCP Keepalive".into());
    }
    Ok(Keepalive {
        timeout: ka.timeout().map(u16::from),
    })
}

pub fn encode_keepalive(value: Keepalive) -> Result<Vec<u8>, String> {
    let ka = TcpKeepalive::new(value.timeout.map(Into::into));
    let mut out = Vec::with_capacity(ka.compose_len() as usize);
    let _ = ka.compose_option(&mut out);
    Ok(out)
}

pub fn decode_padding(bytes: &[u8]) -> Result<u16, String> {
    if bytes.len() > u16::MAX as usize {
        return Err("EDNS Padding exceeds 65535 bytes".into());
    }
    let mut parser = Parser::from_ref(&bytes);
    let pad = Padding::<&[u8]>::parse(&mut parser).map_err(|e| e.to_string())?;
    if parser.remaining() != 0 {
        return Err("trailing bytes in EDNS Padding".into());
    }
    Ok(pad.as_slice().len() as u16)
}

pub fn encode_padding(length: u16) -> Result<Vec<u8>, String> {
    let pad = Padding::from_octets(vec![0u8; usize::from(length)]).map_err(|e| e.to_string())?;
    Ok(pad.into_octets())
}

fn validate_option_ref(code: u16, data: &[u8]) -> Result<(), String> {
    match code {
        8 => {
            decode_ecs(data)?;
        }
        10 => {
            decode_cookie(data)?;
        }
        11 => {
            decode_keepalive(data)?;
        }
        12 => {
            decode_padding(data)?;
        }
        15 if data.len() < 2 => return Err("short EDE option".into()),
        _ => (),
    }
    Ok(())
}

pub fn validate_options(opt: &Opt<&[u8]>) -> Result<(), String> {
    let _ = validate_options_with_ecs(opt)?;
    Ok(())
}

pub fn validate_options_with_ecs(opt: &Opt<&[u8]>) -> Result<Option<Ecs>, String> {
    let mut ecs_out: Option<Ecs> = None;
    for item in opt.iter::<UnknownOptData<_>>() {
        let item = item.map_err(|e| e.to_string())?;
        let code = item.code().to_int();
        if code == 8 {
            if ecs_out.is_some() {
                return Err("duplicate ECS option in OPT record".into());
            }
            ecs_out = Some(decode_ecs(item.data())?);
            continue;
        }
        validate_option_ref(code, item.data())?;
    }
    Ok(ecs_out)
}

pub fn decode_options(opt: &Opt<&[u8]>) -> Result<Vec<EdnsOption>, String> {
    let mut options = Vec::new();
    let mut seen_ecs = false;
    for item in opt.iter::<UnknownOptData<_>>() {
        let item = item.map_err(|e| e.to_string())?;
        let code = item.code().to_int();
        if code == 8 {
            if seen_ecs {
                return Err("duplicate ECS option in OPT record".into());
            }
            seen_ecs = true;
        }
        let data = item.data();
        validate_option_ref(code, data)?;
        options.push(EdnsOption {
            code,
            data: data.to_vec(),
        });
    }
    Ok(options)
}

pub fn encode_options(options: &[EdnsOption]) -> Result<Vec<u8>, String> {
    encode_options_filtered(options, false)
}

pub fn encode_options_filtered(
    options: &[EdnsOption],
    skip_padding: bool,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut seen_ecs = false;
    for option in options {
        if skip_padding && option.code == 12 {
            continue;
        }
        if option.code == 8 {
            if seen_ecs {
                return Err("duplicate ECS option in OPT record".into());
            }
            seen_ecs = true;
        }
        validate_option_ref(option.code, &option.data)?;
        let item = UnknownOptData::new(OptionCode::from_int(option.code), &option.data)
            .map_err(|e| e.to_string())?;
        out.extend_from_slice(&option.code.to_be_bytes());
        out.extend_from_slice(&item.compose_len().to_be_bytes());
        let _ = item.compose_option(&mut out);
        if out.len() > 65535 {
            return Err("EDNS options exceed 65535 bytes".into());
        }
    }
    Ok(out)
}

pub fn strip_padding_raw(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let opt = Opt::from_slice(bytes).map_err(|e| e.to_string())?;
    let opt_ref = opt.for_slice_ref();
    let mut out = Vec::with_capacity(bytes.len());
    let mut seen_ecs = false;
    for item in opt_ref.iter::<UnknownOptData<_>>() {
        let item = item.map_err(|e| e.to_string())?;
        let code = item.code().to_int();
        if code == 12 {
            continue;
        }
        if code == 8 {
            if seen_ecs {
                return Err("duplicate ECS option in OPT record".into());
            }
            seen_ecs = true;
        }
        let data = item.data();
        validate_option_ref(code, data)?;
        out.extend_from_slice(&code.to_be_bytes());
        out.extend_from_slice(&item.compose_len().to_be_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}
