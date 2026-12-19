// 密码加密与加密备份。与 C# 版兼容：
// - 密码：Windows DPAPI（CryptProtectData / CryptUnprotectData，无 entropy），输出 base64。
// - 备份：PBKDF2-SHA256（10000 轮）派生 32 字节密钥，AES-256-CBC + PKCS7，
//   文件格式 RDPBACKUP1\nsalt\niv\ncipher\n。

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};
use windows::core::PCWSTR;

/// DPAPI 加密：返回 base64 字符串（无 entropy，与 C# 版一致）。
/// C# 的 ProtectedData.Protect 接收 UTF-16LE 字节，这里保持一致。
pub fn protect_password(plain: &str) -> String {
    let data: Vec<u8> = plain.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        CryptProtectData(&in_blob, PCWSTR::null(), None, None, None, 0, &mut out_blob)
    };
    if ok.is_err() || out_blob.pbData.is_null() {
        return String::new();
    }
    let len = out_blob.cbData as usize;
    let bytes = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
    let b64 = STANDARD.encode(bytes);
    unsafe {
        windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
    }
    let _ = &mut in_blob;
    b64
}

/// DPAPI 解密：base64 字符串还原明文。失败返回 None。
pub fn unprotect_password(b64: &str) -> Option<String> {
    let bytes = STANDARD.decode(b64).ok()?;
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        CryptUnprotectData(&in_blob, None, None, None, None, 0, &mut out_blob)
    };
    if ok.is_err() || out_blob.pbData.is_null() {
        return None;
    }
    let len = out_blob.cbData as usize;
    let raw = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
    let mut units = Vec::with_capacity(len / 2);
    for chunk in raw.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let text = String::from_utf16_lossy(&units);
    unsafe {
        windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
    }
    let _ = &mut in_blob;
    Some(text)
}

const MAGIC: &str = "RDPBACKUP1";
const PAYLOAD: &str = "RDPDATA1\n";
const ITER: u32 = 10000;

/// 生成加密备份内容（与 C# 版格式一致）。
pub fn encrypt_backup(plain_xml: &str, password: &str) -> String {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut iv);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ITER, &mut key);

    let data = format!("{PAYLOAD}{plain_xml}").into_bytes();
    // PKCS7 填充：块大小 16，填充后长度 = (len/16+1)*16
    let mut buf = vec![0u8; (data.len() / 16 + 1) * 16];
    buf[..data.len()].copy_from_slice(&data);
    let cipher = Encryptor::<Aes256>::new_from_slices(&key, &iv)
        .expect("key/iv 长度合法")
        .encrypt_padded_mut::<block_padding::Pkcs7>(&mut buf, data.len())
        .expect("buffer 足够")
        .to_vec();

    format!(
        "{MAGIC}\n{}\n{}\n{}",
        STANDARD.encode(salt),
        STANDARD.encode(iv),
        STANDARD.encode(cipher)
    )
}

/// 解密备份内容。主密码错误或格式损坏返回 Err。
pub fn decrypt_backup(blob: &str, password: &str) -> Result<String, String> {
    let cleaned = blob.replace('\r', "");
    let parts: Vec<&str> = cleaned
        .split('\n')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 4 || parts[0] != MAGIC {
        return Err("不是有效的加密备份文件".into());
    }
    let salt = STANDARD.decode(parts[1]).map_err(|e| e.to_string())?;
    let iv = STANDARD.decode(parts[2]).map_err(|e| e.to_string())?;
    let cipher = STANDARD.decode(parts[3]).map_err(|e| e.to_string())?;

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ITER, &mut key);

    let mut buf = cipher.clone();
    let plain = Decryptor::<Aes256>::new_from_slices(&key, &iv)
        .map_err(|e| e.to_string())?
        .decrypt_padded_mut::<block_padding::Pkcs7>(&mut buf)
        .map_err(|_| "主密码错误，或备份文件已损坏".to_string())?
        .to_vec();

    let text = String::from_utf8_lossy(&plain);
    if !text.starts_with(PAYLOAD) {
        return Err("主密码错误，或备份文件已损坏".into());
    }
    Ok(text[PAYLOAD.len()..].to_string())
}
