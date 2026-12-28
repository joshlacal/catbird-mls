use crate::blob_crypto::{encrypt_blob, BlobCryptoError};
use audiopus::{
    coder::{Decoder, Encoder},
    Application, Channels, MutSignals, SampleRate,
};
use ogg::reading::PacketReader;
use ogg::writing::PacketWriter;
use std::io::{Cursor, Read};

const OPUS_SAMPLE_RATE: u32 = 48_000;
const OPUS_FRAME_SIZE: usize = 960; // 20ms at 48kHz
const WAVEFORM_SAMPLES: usize = 64;
const MAX_DURATION_SECS: u64 = 300; // 5 minutes
const OPUS_BITRATE: i32 = 64_000; // 64kbps for crisp voice quality

// ── Decode-side DoS bounds ────────────────────────────────────────────
// `decode_opus_to_pcm` consumes attacker-supplied Opus/OGG bytes (voice
// attachments received from other members). Without bounds a tiny crafted
// file can drive unbounded work and memory allocation (decompression bomb).
// The byte, packet, and playable-output caps fail closed before/within decode.
//
// Input cap: a legitimate voice message is <= MAX_DURATION_SECS at
// OPUS_BITRATE. 300 s * 64_000 bit/s / 8 = 2_400_000 bytes of Opus payload.
// We allow generous headroom for OGG container framing (page headers +
// segment tables, one page per 20 ms packet ~= 15_000 pages) and VBR/bitrate
// spikes (an attacker file need not honor our 64 kbps encoder setting), then
// round up to a clean 8 MiB ceiling (~3.3x the nominal payload).
const MAX_OPUS_INPUT_BYTES: usize = 8 * 1024 * 1024;
//
// Decoded-output cap: reject once accumulated PCM would exceed
// MAX_DURATION_SECS of 48 kHz mono i16 audio. 48_000 * 300 = 14_400_000
// samples (= 28.8 MB as i16). Enforced inside the packet loop so allocation
// stops at the bound, not after.
const MAX_DECODED_SAMPLES: usize = OPUS_SAMPLE_RATE as usize * MAX_DURATION_SECS as usize;
// Opus packets may legally be as short as 2.5 ms. OpusHead encodes pre-skip
// as an unsigned 16-bit sample count, so the absolute work budget must cover
// five playable minutes plus every representable pre-skip sample. A tighter
// per-stream limit is derived from the actual header after it is parsed.
const MIN_OPUS_PACKET_SAMPLES: usize = OPUS_SAMPLE_RATE as usize / 400;
const MAX_PRE_SKIP_SAMPLES: usize = u16::MAX as usize;
const MAX_DECODE_PACKETS: usize =
    (MAX_DECODED_SAMPLES + MAX_PRE_SKIP_SAMPLES).div_ceil(MIN_OPUS_PACKET_SAMPLES);
// RFC 6716 permits up to 120 ms in one Opus packet. The reusable decode
// scratch buffer and the sole allowed terminal-padding allowance share this
// bound, so EOS trimming never requires unbounded speculative output.
const MAX_OPUS_PACKET_SAMPLES: usize = OPUS_SAMPLE_RATE as usize * 120 / 1000;

// DSP constants
const NOISE_GATE_THRESHOLD_DB: f32 = -50.0; // Gate floor in dB
const NOISE_GATE_ATTACK_MS: f32 = 1.0; // Fast open
const NOISE_GATE_RELEASE_MS: f32 = 20.0; // Smooth close
const HIGHPASS_CUTOFF_HZ: f32 = 80.0; // Remove rumble below 80Hz
const COMPRESSOR_THRESHOLD_DB: f32 = -18.0; // Start compressing above this
const COMPRESSOR_RATIO: f32 = 4.0; // 4:1 compression ratio
const COMPRESSOR_ATTACK_MS: f32 = 5.0; // Fast attack for punch
const COMPRESSOR_RELEASE_MS: f32 = 50.0; // Moderate release
const COMPRESSOR_MAKEUP_GAIN_DB: f32 = 6.0; // Boost after compression
const TARGET_LUFS: f32 = -16.0; // Loudness target (similar to Discord/podcasts)

/// Result of legacy voice message preparation (`prepare_voice_message` / `ffi_prepare_voice_message`).
///
/// **Legacy note:** [`Self::encrypted_blob`] is already AES-256-GCM encrypted. Do **not** pass
/// `encrypted_blob` to `CatbirdMlsClient::upload_conversation_attachment`, which unconditionally
/// encrypts its input and would double-encrypt the voice payload. Prefer
/// `CatbirdMlsClient::upload_voice_message` for new callers.
#[derive(Debug, Clone)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct VoicePrepareResult {
    pub opus_data: Vec<u8>,
    /// Legacy pre-encrypted AES-256-GCM ciphertext of `opus_data`.
    /// Must **not** be passed to `CatbirdMlsClient::upload_conversation_attachment`.
    pub encrypted_blob: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub sha256: String,
    pub duration_ms: u64,
    pub waveform: Vec<f32>,
    pub size: u64,
}

pub(crate) struct EncodedVoiceMessage {
    pub opus_data: Vec<u8>,
    pub duration_ms: u64,
    pub waveform: Vec<f32>,
}

#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    #[error("failed to read PCM file: {0}")]
    IoError(#[from] std::io::Error),
    #[error("PCM file is empty")]
    EmptyInput,
    #[error("recording exceeds maximum duration of {MAX_DURATION_SECS} seconds")]
    TooLong,
    #[error("Opus input exceeds maximum size of {MAX_OPUS_INPUT_BYTES} bytes")]
    InputTooLarge,
    #[error("decoded audio exceeds maximum duration of {MAX_DURATION_SECS} seconds")]
    DecodedTooLong,
    #[error("Opus packet count exceeds maximum of {limit}")]
    TooManyPackets { limit: usize },
    #[error("Opus encoding failed: {0}")]
    OpusEncode(String),
    #[error("Opus decoding failed: {0}")]
    OpusDecode(String),
    #[error("OGG container error: {0}")]
    OggError(String),
    #[error("blob crypto error: {0}")]
    BlobCrypto(#[from] BlobCryptoError),
    #[error("unsupported sample rate: {0}")]
    UnsupportedSampleRate(u32),
}

// ── DSP Processing Chain ──────────────────────────────────────────────
// Applied in order: high-pass filter → noise gate → compressor → normalize
// Gives voice messages a crisp, broadcast-quality feel (similar to Discord).

/// Convert a linear amplitude to decibels.
fn amplitude_to_db(amp: f32) -> f32 {
    if amp.abs() < 1e-10 {
        -100.0
    } else {
        20.0 * amp.abs().log10()
    }
}

/// Convert decibels to linear amplitude.
fn db_to_amplitude(db: f32) -> f32 {
    10.0_f32.powf(db / 20.0)
}

/// 2nd-order Butterworth high-pass filter to remove low-frequency rumble.
/// Operates on f32 samples in [-1.0, 1.0] range.
fn highpass_filter(samples: &mut [f32], cutoff_hz: f32, sample_rate: f32) {
    if samples.is_empty() {
        return;
    }
    let omega = 2.0 * std::f32::consts::PI * cutoff_hz / sample_rate;
    let cos_omega = omega.cos();
    // Q = 1/sqrt(2) ~= 0.7071 (Butterworth)
    let alpha = omega.sin() / (2.0 * std::f32::consts::FRAC_1_SQRT_2);

    let b0 = (1.0 + cos_omega) / 2.0;
    let b1 = -(1.0 + cos_omega);
    let b2 = (1.0 + cos_omega) / 2.0;
    let a0 = 1.0 + alpha;
    let a1 = -2.0 * cos_omega;
    let a2 = 1.0 - alpha;

    // Normalize coefficients
    let b0 = b0 / a0;
    let b1 = b1 / a0;
    let b2 = b2 / a0;
    let a1 = a1 / a0;
    let a2 = a2 / a0;

    let mut x1 = 0.0_f32;
    let mut x2 = 0.0_f32;
    let mut y1 = 0.0_f32;
    let mut y2 = 0.0_f32;

    for s in samples.iter_mut() {
        let x0 = *s;
        let y0 = b0 * x0 + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2;
        x2 = x1;
        x1 = x0;
        y2 = y1;
        y1 = y0;
        *s = y0;
    }
}

/// Noise gate with smooth attack/release envelope.
/// Silences audio below the threshold to remove background noise.
fn noise_gate(samples: &mut [f32], sample_rate: f32) {
    let threshold = db_to_amplitude(NOISE_GATE_THRESHOLD_DB);
    let attack_coeff = (-1.0 / (NOISE_GATE_ATTACK_MS * 0.001 * sample_rate)).exp();
    let release_coeff = (-1.0 / (NOISE_GATE_RELEASE_MS * 0.001 * sample_rate)).exp();

    let mut envelope = 0.0_f32;

    for s in samples.iter_mut() {
        let abs_sample = s.abs();
        // Smooth envelope follower
        if abs_sample > envelope {
            envelope = attack_coeff * envelope + (1.0 - attack_coeff) * abs_sample;
        } else {
            envelope = release_coeff * envelope + (1.0 - release_coeff) * abs_sample;
        }
        // Apply gate
        if envelope < threshold {
            *s *= envelope / threshold; // Smooth fade to silence
        }
    }
}

/// Dynamic range compressor — makes quiet parts louder, loud parts controlled.
/// This is what gives the "punchy" broadcast quality feel.
fn compress_dynamics(samples: &mut [f32], sample_rate: f32) {
    let threshold = db_to_amplitude(COMPRESSOR_THRESHOLD_DB);
    let attack_coeff = (-1.0 / (COMPRESSOR_ATTACK_MS * 0.001 * sample_rate)).exp();
    let release_coeff = (-1.0 / (COMPRESSOR_RELEASE_MS * 0.001 * sample_rate)).exp();
    let makeup = db_to_amplitude(COMPRESSOR_MAKEUP_GAIN_DB);

    let mut gain_reduction = 1.0_f32;

    for s in samples.iter_mut() {
        let abs_sample = s.abs();

        // Compute target gain reduction
        let target_gain = if abs_sample > threshold {
            let over_db = amplitude_to_db(abs_sample) - COMPRESSOR_THRESHOLD_DB;
            let compressed_over = over_db / COMPRESSOR_RATIO;
            let target_db = COMPRESSOR_THRESHOLD_DB + compressed_over;
            db_to_amplitude(target_db) / abs_sample.max(1e-10)
        } else {
            1.0
        };

        // Smooth gain changes
        if target_gain < gain_reduction {
            gain_reduction = attack_coeff * gain_reduction + (1.0 - attack_coeff) * target_gain;
        } else {
            gain_reduction = release_coeff * gain_reduction + (1.0 - release_coeff) * target_gain;
        }

        // Apply compression + makeup gain
        *s *= gain_reduction * makeup;
    }
}

/// Loudness-normalize to target LUFS with peak limiting.
fn loudness_normalize(samples: &mut [f32]) {
    if samples.is_empty() {
        return;
    }

    // Compute RMS (approximation of loudness)
    let rms = (samples.iter().map(|&s| s * s).sum::<f32>() / samples.len() as f32).sqrt();
    if rms < 1e-10 {
        return;
    }

    let current_db = amplitude_to_db(rms);
    let gain_db = TARGET_LUFS - current_db;
    let gain = db_to_amplitude(gain_db);

    // Apply gain
    for s in samples.iter_mut() {
        *s *= gain;
    }

    // Soft-clip limiter to prevent overs (tanh-based)
    let peak = samples.iter().map(|s| s.abs()).fold(0.0_f32, f32::max);
    if peak > 0.95 {
        let ceiling = 0.95;
        for s in samples.iter_mut() {
            if s.abs() > ceiling {
                *s = s.signum() * (ceiling + (1.0 - ceiling) * ((*s).abs() - ceiling).tanh());
            }
        }
    }
}

/// Full voice processing DSP chain: filter → gate → compress → normalize.
/// Transforms raw mic input into broadcast-quality voice audio.
fn process_voice_dsp(pcm_f32: &mut [f32], sample_rate: f32) {
    highpass_filter(pcm_f32, HIGHPASS_CUTOFF_HZ, sample_rate);
    noise_gate(pcm_f32, sample_rate);
    compress_dynamics(pcm_f32, sample_rate);
    loudness_normalize(pcm_f32);
}

/// Convert i16 PCM to f32 [-1.0, 1.0] range.
fn i16_to_f32(samples: &[i16]) -> Vec<f32> {
    samples
        .iter()
        .map(|&s| s as f32 / i16::MAX as f32)
        .collect()
}

/// Convert f32 [-1.0, 1.0] back to i16 with clamping.
fn f32_to_i16(samples: &[f32]) -> Vec<i16> {
    samples
        .iter()
        .map(|&s| {
            (s * i16::MAX as f32)
                .round()
                .clamp(i16::MIN as f32, i16::MAX as f32) as i16
        })
        .collect()
}

// ── End DSP ──────────────────────────────────────────────────────────

/// Extract 64 peak-normalized waveform samples from PCM data.
/// Input: 16-bit LE mono PCM samples.
fn extract_waveform(pcm_i16: &[i16]) -> Vec<f32> {
    if pcm_i16.is_empty() {
        return vec![0.0; WAVEFORM_SAMPLES];
    }

    let chunk_size = pcm_i16.len() / WAVEFORM_SAMPLES;
    if chunk_size == 0 {
        let mut waveform: Vec<f32> = pcm_i16
            .iter()
            .map(|&s| (s as f32 / i16::MAX as f32).abs())
            .collect();
        waveform.resize(WAVEFORM_SAMPLES, 0.0);
        return waveform;
    }

    let mut peaks: Vec<f32> = pcm_i16
        .chunks(chunk_size)
        .take(WAVEFORM_SAMPLES)
        .map(|chunk| {
            chunk
                .iter()
                .map(|&s| (s as f32 / i16::MAX as f32).abs())
                .fold(0.0_f32, f32::max)
        })
        .collect();

    // Normalize to 0.0–1.0
    let max_peak = peaks.iter().copied().fold(0.0_f32, f32::max);
    if max_peak > 0.0 {
        for p in &mut peaks {
            *p /= max_peak;
        }
    }

    peaks.resize(WAVEFORM_SAMPLES, 0.0);
    peaks
}

/// Resample 16-bit PCM from `from_rate` to `to_rate` using linear interpolation.
fn resample_linear(samples: &[i16], from_rate: u32, to_rate: u32) -> Vec<i16> {
    if from_rate == to_rate {
        return samples.to_vec();
    }
    let ratio = from_rate as f64 / to_rate as f64;
    let out_len = (samples.len() as f64 / ratio).ceil() as usize;
    let mut output = Vec::with_capacity(out_len);

    for i in 0..out_len {
        let src_pos = i as f64 * ratio;
        let idx = src_pos as usize;
        let frac = src_pos - idx as f64;

        let s0 = samples[idx] as f64;
        let s1 = if idx + 1 < samples.len() {
            samples[idx + 1] as f64
        } else {
            s0
        };
        let interpolated = s0 + frac * (s1 - s0);
        output.push(interpolated.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16);
    }

    output
}

/// Encode 16-bit LE mono PCM samples to Opus-in-OGG.
fn encode_opus_ogg(pcm_48k: &[i16]) -> Result<Vec<u8>, VoiceError> {
    let mut encoder = Encoder::new(SampleRate::Hz48000, Channels::Mono, Application::Voip)
        .map_err(|e| VoiceError::OpusEncode(e.to_string()))?;

    // Set bitrate via CTL request (OPUS_SET_BITRATE_REQUEST = 4002)
    encoder
        .set_encoder_ctl_request(4002, OPUS_BITRATE)
        .map_err(|e| VoiceError::OpusEncode(e.to_string()))?;

    // Tell Opus this is voice (OPUS_SET_SIGNAL_REQUEST = 4024, OPUS_SIGNAL_VOICE = 3001)
    // Enables internal noise suppression and voice-optimized encoding
    encoder
        .set_encoder_ctl_request(4024, 3001)
        .map_err(|e| VoiceError::OpusEncode(e.to_string()))?;

    let mut ogg_buf = Vec::new();
    let serial = rand::random::<u32>();
    let mut writer = PacketWriter::new(Cursor::new(&mut ogg_buf));

    // OpusHead header packet
    let mut opus_head = Vec::with_capacity(19);
    opus_head.extend_from_slice(b"OpusHead");
    opus_head.push(1); // version
    opus_head.push(1); // channel count (mono)
    opus_head.extend_from_slice(&0u16.to_le_bytes()); // pre-skip
    opus_head.extend_from_slice(&48000u32.to_le_bytes()); // input sample rate
    opus_head.extend_from_slice(&0i16.to_le_bytes()); // output gain
    opus_head.push(0); // channel mapping family

    writer
        .write_packet(opus_head, serial, ogg::PacketWriteEndInfo::EndPage, 0)
        .map_err(|e| VoiceError::OggError(e.to_string()))?;

    // OpusTags header packet
    let vendor = b"catbird-mls";
    let mut opus_tags = Vec::new();
    opus_tags.extend_from_slice(b"OpusTags");
    opus_tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    opus_tags.extend_from_slice(vendor);
    opus_tags.extend_from_slice(&0u32.to_le_bytes()); // no user comments

    writer
        .write_packet(opus_tags, serial, ogg::PacketWriteEndInfo::EndPage, 0)
        .map_err(|e| VoiceError::OggError(e.to_string()))?;

    // Encode audio frames
    let mut output_buf = vec![0u8; 4000]; // max Opus packet
    let mut granule_pos: u64 = 0;
    let chunks: Vec<&[i16]> = pcm_48k.chunks(OPUS_FRAME_SIZE).collect();
    let total_chunks = chunks.len();

    for (i, chunk) in chunks.into_iter().enumerate() {
        let frame: Vec<i16> = if chunk.len() < OPUS_FRAME_SIZE {
            let mut padded = chunk.to_vec();
            padded.resize(OPUS_FRAME_SIZE, 0);
            padded
        } else {
            chunk.to_vec()
        };

        let encoded_len = encoder
            .encode(&frame, &mut output_buf)
            .map_err(|e| VoiceError::OpusEncode(e.to_string()))?;

        granule_pos += OPUS_FRAME_SIZE as u64;

        let is_last = i == total_chunks - 1;
        let end_info = if is_last {
            ogg::PacketWriteEndInfo::EndStream
        } else {
            ogg::PacketWriteEndInfo::NormalPacket
        };

        writer
            .write_packet(
                output_buf[..encoded_len].to_vec(),
                serial,
                end_info,
                granule_pos,
            )
            .map_err(|e| VoiceError::OggError(e.to_string()))?;
    }

    drop(writer);
    Ok(ogg_buf)
}

/// Encode PCM file to Opus, extract waveform, encrypt blob.
///
/// The platform records audio natively, decodes to 16-bit LE mono PCM,
/// writes to a temp file, and passes the path here.
/// Encode a recorded 16-bit LE mono PCM file to plaintext Opus-in-OGG and extract duration + 64-bar waveform.
///
/// Unlike [`prepare_voice_message`], this helper does **not** encrypt the Opus payload so callers
/// such as `CatbirdMlsClient::upload_voice_message` can hand the plaintext directly to
/// `upload_conversation_attachment` and encrypt exactly once.
pub(crate) fn encode_voice_message(
    pcm_path: &str,
    sample_rate: u32,
) -> Result<EncodedVoiceMessage, VoiceError> {
    if !matches!(sample_rate, 8000 | 12000 | 16000 | 24000 | 44100 | 48000) {
        return Err(VoiceError::UnsupportedSampleRate(sample_rate));
    }

    let meta = std::fs::symlink_metadata(pcm_path)?;
    if !meta.file_type().is_file() {
        return Err(VoiceError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PCM path must be a regular file",
        )));
    }
    if meta.len() == 0 {
        return Err(VoiceError::EmptyInput);
    }
    let max_pcm_bytes = MAX_DURATION_SECS
        .saturating_mul(u64::from(sample_rate))
        .saturating_mul(2);
    if meta.len() > max_pcm_bytes {
        return Err(VoiceError::TooLong);
    }

    let file = std::fs::File::open(pcm_path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(VoiceError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened PCM handle is not a regular file",
        )));
    }
    let mut raw_bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::io::Read::take(file, max_pcm_bytes.saturating_add(1)).read_to_end(&mut raw_bytes)?;
    if raw_bytes.is_empty() {
        return Err(VoiceError::EmptyInput);
    }
    if raw_bytes.len() as u64 > max_pcm_bytes {
        return Err(VoiceError::TooLong);
    }

    // Convert bytes to i16 samples
    let pcm_i16: Vec<i16> = raw_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| i16::from_le_bytes(*c))
        .collect();

    // Check duration
    let duration_secs = pcm_i16.len() as u64 / sample_rate as u64;
    if duration_secs > MAX_DURATION_SECS {
        return Err(VoiceError::TooLong);
    }

    // Extract waveform from original PCM (before resampling)
    let waveform = extract_waveform(&pcm_i16);

    // Resample to 48kHz for Opus
    let pcm_48k_raw = resample_linear(&pcm_i16, sample_rate, OPUS_SAMPLE_RATE);

    // Apply voice processing DSP chain (filter → gate → compress → normalize)
    let mut pcm_f32 = i16_to_f32(&pcm_48k_raw);
    process_voice_dsp(&mut pcm_f32, OPUS_SAMPLE_RATE as f32);
    let pcm_48k = f32_to_i16(&pcm_f32);

    // Compute duration from resampled data
    let duration_ms = (pcm_48k.len() as u64 * 1000) / OPUS_SAMPLE_RATE as u64;

    // Encode to Opus-in-OGG
    let opus_data = encode_opus_ogg(&pcm_48k)?;

    Ok(EncodedVoiceMessage {
        opus_data,
        duration_ms,
        waveform,
    })
}

/// Legacy voice message preparation: encodes PCM to Opus-in-OGG, extracts waveform, and seals an AES-256-GCM blob.
///
/// **Legacy note:** `VoicePrepareResult.encrypted_blob` is already encrypted and must **not** be
/// passed to `CatbirdMlsClient::upload_conversation_attachment`. Prefer
/// `CatbirdMlsClient::upload_voice_message` for Space-backed voice attachments.
pub fn prepare_voice_message(
    pcm_path: &str,
    sample_rate: u32,
) -> Result<VoicePrepareResult, VoiceError> {
    let encoded = encode_voice_message(pcm_path, sample_rate)?;

    // Encrypt blob (same AES-256-GCM as images)
    let encrypted = encrypt_blob(&encoded.opus_data)?;

    Ok(VoicePrepareResult {
        size: encoded.opus_data.len() as u64,
        opus_data: encoded.opus_data,
        encrypted_blob: encrypted.ciphertext,
        key: encrypted.key,
        iv: encrypted.iv,
        sha256: encrypted.sha256,
        duration_ms: encoded.duration_ms,
        waveform: encoded.waveform,
    })
}

/// Decode Opus-in-OGG back to 16-bit LE mono PCM at 48kHz.
/// iOS can't play Opus OGG natively, so this decodes to PCM for AVAudioPlayer.
pub fn decode_opus_to_pcm(opus_ogg: &[u8]) -> Result<Vec<u8>, VoiceError> {
    // Fail closed on an oversized compressed input before touching the decoder.
    if opus_ogg.len() > MAX_OPUS_INPUT_BYTES {
        return Err(VoiceError::InputTooLarge);
    }

    let mut reader = PacketReader::new(Cursor::new(opus_ogg));
    let mut decoder = Decoder::new(SampleRate::Hz48000, Channels::Mono)
        .map_err(|e| VoiceError::OpusDecode(e.to_string()))?;

    let mut all_pcm: Vec<i16> = Vec::new();
    let mut skipped_headers = 0;
    let mut pre_skip = 0usize;
    let mut pre_skip_remaining = 0usize;
    let mut stream_packet_limit = MAX_DECODE_PACKETS;
    let mut packet_count = 0usize;
    let mut decoded_stream_samples = 0usize;
    let mut saw_eos = false;
    let mut decode_buf = vec![0i16; MAX_OPUS_PACKET_SAMPLES];

    while let Some(packet) = reader
        .read_packet()
        .map_err(|e| VoiceError::OggError(e.to_string()))?
    {
        // Parse OpusHead rather than merely skipping it: its pre-skip is part
        // of the Ogg/Opus timeline and must not consume the playable-duration
        // budget. This decoder supports the mono mapping emitted by Catbird.
        if skipped_headers == 0 {
            if packet.data.len() < 19
                || !packet.data.starts_with(b"OpusHead")
                || packet.data[8] != 1
            {
                return Err(VoiceError::OggError(
                    "invalid or unsupported OpusHead".to_string(),
                ));
            }
            pre_skip = u16::from_le_bytes([packet.data[10], packet.data[11]]) as usize;
            pre_skip_remaining = pre_skip;
            stream_packet_limit =
                (MAX_DECODED_SAMPLES + pre_skip).div_ceil(MIN_OPUS_PACKET_SAMPLES);
            skipped_headers += 1;
            continue;
        }
        if skipped_headers == 1 {
            if !packet.data.starts_with(b"OpusTags") {
                return Err(VoiceError::OggError("missing OpusTags".to_string()));
            }
            skipped_headers += 1;
            continue;
        }

        // Count before invoking the codec or growing output. The compressed
        // byte limit alone does not bound work because valid 2.5 ms packets
        // can be only a few bytes each.
        packet_count = packet_count
            .checked_add(1)
            .ok_or(VoiceError::TooManyPackets {
                limit: stream_packet_limit,
            })?;
        if packet_count > stream_packet_limit {
            return Err(VoiceError::TooManyPackets {
                limit: stream_packet_limit,
            });
        }

        let output_signals: MutSignals<'_, i16> = (&mut decode_buf)
            .try_into()
            .map_err(|e: audiopus::Error| VoiceError::OpusDecode(e.to_string()))?;
        let input_packet: audiopus::packet::Packet<'_> = (&packet.data[..])
            .try_into()
            .map_err(|e: audiopus::Error| VoiceError::OpusDecode(e.to_string()))?;
        let decoded_samples = decoder
            .decode(Some(input_packet), output_signals, false)
            .map_err(|e| VoiceError::OpusDecode(e.to_string()))?;

        decoded_stream_samples = decoded_stream_samples
            .checked_add(decoded_samples)
            .ok_or(VoiceError::DecodedTooLong)?;
        let skip_now = pre_skip_remaining.min(decoded_samples);
        pre_skip_remaining -= skip_now;
        let playable = &decode_buf[skip_now..decoded_samples];

        // The EOS granule can trim encoder delay/end padding from the final
        // packet. Buffer no more than one legal packet beyond the playable
        // limit while waiting for that authoritative timeline value.
        let buffered_limit = MAX_DECODED_SAMPLES + MAX_OPUS_PACKET_SAMPLES;
        if all_pcm
            .len()
            .checked_add(playable.len())
            .is_none_or(|len| len > buffered_limit)
        {
            return Err(VoiceError::DecodedTooLong);
        }

        all_pcm.extend_from_slice(playable);

        if packet.last_in_stream() {
            let playable_samples = packet
                .absgp_page()
                .checked_sub(pre_skip as u64)
                .ok_or_else(|| {
                    VoiceError::OggError("EOS granule precedes Opus pre-skip".to_string())
                })?;
            let playable_samples =
                usize::try_from(playable_samples).map_err(|_| VoiceError::DecodedTooLong)?;
            if playable_samples > MAX_DECODED_SAMPLES {
                return Err(VoiceError::DecodedTooLong);
            }
            if packet.absgp_page() > decoded_stream_samples as u64
                || playable_samples > all_pcm.len()
            {
                return Err(VoiceError::OggError(
                    "EOS granule exceeds decoded Opus timeline".to_string(),
                ));
            }
            let trimmed_samples = all_pcm.len() - playable_samples;
            if trimmed_samples > decoded_samples {
                return Err(VoiceError::OggError(
                    "EOS granule trims more than the last Opus packet".to_string(),
                ));
            }
            all_pcm.truncate(playable_samples);
            saw_eos = true;
            break;
        }
    }

    // This API materializes a complete attachment, not a live stream. A
    // truncated/header-only Ogg stream has no authoritative final duration
    // and must never be accepted, even when its decoded output is short.
    if !saw_eos {
        return Err(VoiceError::OggError(
            "missing Ogg Opus EOS page".to_string(),
        ));
    }

    // Convert i16 samples to LE bytes
    let mut pcm_bytes = Vec::with_capacity(all_pcm.len() * 2);
    for sample in &all_pcm {
        pcm_bytes.extend_from_slice(&sample.to_le_bytes());
    }

    Ok(pcm_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const OPUS_TEST_PRE_SKIP: u16 = 312;

    fn generate_sine_pcm(freq_hz: f32, duration_secs: f32, sample_rate: u32) -> Vec<i16> {
        let num_samples = (sample_rate as f32 * duration_secs) as usize;
        (0..num_samples)
            .map(|i| {
                let t = i as f32 / sample_rate as f32;
                (f32::sin(2.0 * std::f32::consts::PI * freq_hz * t) * i16::MAX as f32 * 0.5) as i16
            })
            .collect()
    }

    fn write_pcm_file(samples: &[i16]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for s in samples {
            file.write_all(&s.to_le_bytes()).unwrap();
        }
        file.flush().unwrap();
        file
    }

    /// Build a standards-shaped Ogg/Opus stream whose EOS granule selects
    /// the exact playable duration independently from decoder padding.
    fn encode_ogg_with_timeline(
        playable_samples: usize,
        pre_skip: u16,
        packet_samples: usize,
        packet_count: usize,
        end_stream: bool,
    ) -> Vec<u8> {
        let encoder = Encoder::new(SampleRate::Hz48000, Channels::Mono, Application::Voip).unwrap();
        let frame = vec![0i16; packet_samples];
        let mut encoded = vec![0u8; 4000];
        let encoded_len = encoder.encode(&frame, &mut encoded).unwrap();
        let encoded = encoded[..encoded_len].to_vec();

        let mut ogg_buf = Vec::new();
        let serial = 0xC47B_1A0D;
        let mut writer = PacketWriter::new(Cursor::new(&mut ogg_buf));

        let mut opus_head = Vec::with_capacity(19);
        opus_head.extend_from_slice(b"OpusHead");
        opus_head.push(1);
        opus_head.push(1);
        opus_head.extend_from_slice(&pre_skip.to_le_bytes());
        opus_head.extend_from_slice(&OPUS_SAMPLE_RATE.to_le_bytes());
        opus_head.extend_from_slice(&0i16.to_le_bytes());
        opus_head.push(0);
        writer
            .write_packet(opus_head, serial, ogg::PacketWriteEndInfo::EndPage, 0)
            .unwrap();

        let mut opus_tags = Vec::new();
        opus_tags.extend_from_slice(b"OpusTags");
        opus_tags.extend_from_slice(&0u32.to_le_bytes());
        opus_tags.extend_from_slice(&0u32.to_le_bytes());
        writer
            .write_packet(opus_tags, serial, ogg::PacketWriteEndInfo::EndPage, 0)
            .unwrap();

        let eos_granule = pre_skip as u64 + playable_samples as u64;
        for packet_index in 0..packet_count {
            let is_last = packet_index + 1 == packet_count;
            let granule = if is_last {
                eos_granule
            } else {
                ((packet_index + 1) * packet_samples) as u64
            };
            writer
                .write_packet(
                    encoded.clone(),
                    serial,
                    if is_last {
                        if end_stream {
                            ogg::PacketWriteEndInfo::EndStream
                        } else {
                            ogg::PacketWriteEndInfo::EndPage
                        }
                    } else {
                        ogg::PacketWriteEndInfo::NormalPacket
                    },
                    granule,
                )
                .unwrap();
        }

        drop(writer);
        ogg_buf
    }

    #[test]
    fn test_waveform_extraction() {
        let pcm = generate_sine_pcm(440.0, 1.0, 48000);
        let waveform = extract_waveform(&pcm);
        assert_eq!(waveform.len(), WAVEFORM_SAMPLES);
        assert!(waveform.iter().all(|&v| (0.0..=1.0).contains(&v)));
        assert!(waveform.iter().any(|&v| v > 0.0));
    }

    #[test]
    fn test_waveform_empty_input() {
        let waveform = extract_waveform(&[]);
        assert_eq!(waveform.len(), WAVEFORM_SAMPLES);
        assert!(waveform.iter().all(|&v| v == 0.0));
    }

    #[test]
    fn test_resample_passthrough() {
        let pcm = generate_sine_pcm(440.0, 0.1, 48000);
        let resampled = resample_linear(&pcm, 48000, 48000);
        assert_eq!(resampled.len(), pcm.len());
    }

    #[test]
    fn test_resample_44100_to_48000() {
        let pcm = generate_sine_pcm(440.0, 1.0, 44100);
        let resampled = resample_linear(&pcm, 44100, 48000);
        let expected_len = (pcm.len() as f64 * 48000.0 / 44100.0).ceil() as usize;
        assert!((resampled.len() as i64 - expected_len as i64).abs() <= 1);
    }

    #[test]
    fn test_opus_encode_decode_roundtrip() {
        let pcm = generate_sine_pcm(440.0, 0.5, 48000);
        let opus_data = encode_opus_ogg(&pcm).unwrap();
        assert!(!opus_data.is_empty());
        assert_eq!(&opus_data[..4], b"OggS");

        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert!(!decoded.is_empty());
        let decoded_samples = decoded.len() / 2;
        let original_duration_ms = (pcm.len() * 1000) / 48000;
        let decoded_duration_ms = (decoded_samples * 1000) / 48000;
        assert!((decoded_duration_ms as i64 - original_duration_ms as i64).abs() < 40);
    }

    #[test]
    fn test_prepare_voice_message_full_pipeline() {
        let pcm = generate_sine_pcm(440.0, 2.0, 48000);
        let file = write_pcm_file(&pcm);

        let result = prepare_voice_message(file.path().to_str().unwrap(), 48000).unwrap();

        assert!(!result.opus_data.is_empty());
        assert!(!result.encrypted_blob.is_empty());
        assert_eq!(result.key.len(), 32);
        assert_eq!(result.iv.len(), 12);
        assert!(!result.sha256.is_empty());
        assert_eq!(result.waveform.len(), WAVEFORM_SAMPLES);
        assert!((result.duration_ms as i64 - 2000).abs() < 100);
        assert!(result.size < pcm.len() as u64 * 2);
    }

    #[test]
    fn test_prepare_voice_message_44100_input() {
        let pcm = generate_sine_pcm(440.0, 1.0, 44100);
        let file = write_pcm_file(&pcm);

        let result = prepare_voice_message(file.path().to_str().unwrap(), 44100).unwrap();

        assert!(!result.opus_data.is_empty());
        assert!((result.duration_ms as i64 - 1000).abs() < 100);
    }

    #[test]
    fn test_prepare_rejects_empty() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let err = prepare_voice_message(file.path().to_str().unwrap(), 48000);
        assert!(matches!(err, Err(VoiceError::EmptyInput)));
    }

    #[test]
    fn test_encrypted_blob_decrypts_to_opus() {
        let pcm = generate_sine_pcm(440.0, 0.5, 48000);
        let file = write_pcm_file(&pcm);
        let result = prepare_voice_message(file.path().to_str().unwrap(), 48000).unwrap();

        let decrypted = crate::blob_crypto::decrypt_blob(
            &result.encrypted_blob,
            &result.key,
            &result.iv,
            &result.sha256,
        )
        .unwrap();

        assert_eq!(decrypted, result.opus_data);
    }

    #[test]
    fn test_decode_rejects_oversized_input() {
        // A compressed input larger than the ceiling must be rejected before
        // any decoding work happens.
        let oversized = vec![0u8; MAX_OPUS_INPUT_BYTES + 1];
        let err = decode_opus_to_pcm(&oversized);
        assert!(matches!(err, Err(VoiceError::InputTooLarge)));
    }

    #[test]
    fn test_decode_accepts_input_at_exact_byte_limit() {
        let exact_limit = vec![0u8; MAX_OPUS_INPUT_BYTES];
        let err = decode_opus_to_pcm(&exact_limit).unwrap_err();
        assert!(!matches!(err, VoiceError::InputTooLarge));
    }

    #[test]
    fn test_decode_rejects_malformed_ogg() {
        let err = decode_opus_to_pcm(b"not an Ogg container").unwrap_err();
        assert!(matches!(err, VoiceError::OggError(_)));
    }

    #[test]
    fn test_decode_accepts_exact_playable_duration_with_preskip_and_eos_padding() {
        let raw_samples = MAX_DECODED_SAMPLES + OPUS_TEST_PRE_SKIP as usize;
        let packet_count = raw_samples.div_ceil(OPUS_FRAME_SIZE);
        let opus_data = encode_ogg_with_timeline(
            MAX_DECODED_SAMPLES,
            OPUS_TEST_PRE_SKIP,
            OPUS_FRAME_SIZE,
            packet_count,
            true,
        );

        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert_eq!(decoded.len(), MAX_DECODED_SAMPLES * 2);
    }

    #[test]
    fn test_decode_rejects_first_playable_sample_over_duration_limit() {
        let playable_samples = MAX_DECODED_SAMPLES + 1;
        let raw_samples = playable_samples + OPUS_TEST_PRE_SKIP as usize;
        let packet_count = raw_samples.div_ceil(OPUS_FRAME_SIZE);
        assert!(
            packet_count * OPUS_FRAME_SIZE - OPUS_TEST_PRE_SKIP as usize
                <= MAX_DECODED_SAMPLES + MAX_OPUS_PACKET_SAMPLES,
            "fixture must fit the bounded EOS-padding allowance before its granule rejects it"
        );
        let opus_data = encode_ogg_with_timeline(
            playable_samples,
            OPUS_TEST_PRE_SKIP,
            OPUS_FRAME_SIZE,
            packet_count,
            true,
        );

        assert!(matches!(
            decode_opus_to_pcm(&opus_data),
            Err(VoiceError::DecodedTooLong)
        ));
    }

    #[test]
    fn test_decode_accepts_exact_legal_minimum_duration_packet_count() {
        let packet_samples = 120; // Opus minimum duration: 2.5 ms at 48 kHz.
        let packet_count = MAX_DECODED_SAMPLES / packet_samples;
        let opus_data =
            encode_ogg_with_timeline(MAX_DECODED_SAMPLES, 0, packet_samples, packet_count, true);

        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert_eq!(decoded.len(), MAX_DECODED_SAMPLES * 2);
    }

    #[test]
    fn test_decode_packet_budget_includes_actual_preskip_at_exact_limit() {
        let packet_samples = 120;
        let packet_count =
            (MAX_DECODED_SAMPLES + OPUS_TEST_PRE_SKIP as usize).div_ceil(packet_samples);
        assert_eq!(packet_count, 120_003);
        let opus_data = encode_ogg_with_timeline(
            MAX_DECODED_SAMPLES,
            OPUS_TEST_PRE_SKIP,
            packet_samples,
            packet_count,
            true,
        );

        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert_eq!(decoded.len(), MAX_DECODED_SAMPLES * 2);
    }

    #[test]
    fn test_decode_rejects_first_packet_over_preskip_adjusted_budget() {
        let packet_samples = 120;
        let packet_count =
            (MAX_DECODED_SAMPLES + OPUS_TEST_PRE_SKIP as usize).div_ceil(packet_samples) + 1;
        let opus_data = encode_ogg_with_timeline(
            MAX_DECODED_SAMPLES,
            OPUS_TEST_PRE_SKIP,
            packet_samples,
            packet_count,
            true,
        );

        let err = decode_opus_to_pcm(&opus_data).unwrap_err();
        assert!(err.to_string().contains("packet count"));
    }

    #[test]
    fn test_decode_rejects_first_packet_over_work_budget_before_decode() {
        let packet_samples = 120;
        let packet_count = MAX_DECODED_SAMPLES / packet_samples + 1;
        let opus_data =
            encode_ogg_with_timeline(MAX_DECODED_SAMPLES, 0, packet_samples, packet_count, true);

        let err = decode_opus_to_pcm(&opus_data).unwrap_err();
        assert!(err.to_string().contains("packet count"));
    }

    #[test]
    fn test_decode_missing_eos_cannot_claim_terminal_padding_allowance() {
        let raw_samples = MAX_DECODED_SAMPLES + OPUS_TEST_PRE_SKIP as usize;
        let packet_count = raw_samples.div_ceil(OPUS_FRAME_SIZE);
        let opus_data = encode_ogg_with_timeline(
            MAX_DECODED_SAMPLES,
            OPUS_TEST_PRE_SKIP,
            OPUS_FRAME_SIZE,
            packet_count,
            false,
        );

        assert!(matches!(
            decode_opus_to_pcm(&opus_data),
            Err(VoiceError::OggError(message)) if message.contains("EOS")
        ));
    }

    #[test]
    fn test_decode_rejects_short_stream_without_eos() {
        let opus_data = encode_ogg_with_timeline(120, 0, 120, 1, false);
        assert!(matches!(
            decode_opus_to_pcm(&opus_data),
            Err(VoiceError::OggError(message)) if message.contains("EOS")
        ));
    }

    #[test]
    fn test_decode_rejects_header_only_stream_without_eos() {
        let opus_data = encode_ogg_with_timeline(0, 0, 120, 0, false);
        assert!(matches!(
            decode_opus_to_pcm(&opus_data),
            Err(VoiceError::OggError(message)) if message.contains("EOS")
        ));
    }

    #[test]
    fn test_decode_allows_eos_to_trim_exactly_one_last_packet() {
        let opus_data = encode_ogg_with_timeline(OPUS_FRAME_SIZE, 0, OPUS_FRAME_SIZE, 2, true);
        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert_eq!(decoded.len(), OPUS_FRAME_SIZE * 2);
    }

    #[test]
    fn test_decode_rejects_eos_trimming_more_than_last_packet() {
        let opus_data = encode_ogg_with_timeline(OPUS_FRAME_SIZE - 1, 0, OPUS_FRAME_SIZE, 2, true);
        assert!(matches!(
            decode_opus_to_pcm(&opus_data),
            Err(VoiceError::OggError(message)) if message.contains("last Opus packet")
        ));
    }

    #[test]
    fn test_decode_rejects_eos_granule_beyond_decoded_timeline() {
        let opus_data = encode_ogg_with_timeline(OPUS_FRAME_SIZE * 2, 0, OPUS_FRAME_SIZE, 1, true);

        let err = decode_opus_to_pcm(&opus_data).unwrap_err();
        assert!(matches!(err, VoiceError::OggError(_)));
    }

    #[test]
    fn test_decode_rejects_output_bomb() {
        // Encode a stream longer than MAX_DURATION_SECS. The compressed bytes
        // stay well under the input cap (silence compresses tiny), so the
        // stream passes the input check and must be rejected mid-loop by the
        // decoded-output bound. The encode path itself imposes no duration cap
        // (that lives in prepare_voice_message), so this is a valid OGG Opus
        // stream whose decoded PCM exceeds the duration ceiling.
        let over_limit_secs = MAX_DURATION_SECS as f32 + 5.0;
        let pcm = generate_sine_pcm(440.0, over_limit_secs, 48000);
        let opus_data = encode_opus_ogg(&pcm).unwrap();
        assert!(
            opus_data.len() <= MAX_OPUS_INPUT_BYTES,
            "crafted stream must stay under the input cap to exercise the output bound"
        );

        let err = decode_opus_to_pcm(&opus_data);
        assert!(matches!(err, Err(VoiceError::DecodedTooLong)));
    }

    #[test]
    fn test_decode_within_bounds_ok() {
        // A legitimate short clip stays under both bounds and round-trips.
        let pcm = generate_sine_pcm(440.0, 1.0, 48000);
        let opus_data = encode_opus_ogg(&pcm).unwrap();
        assert!(opus_data.len() <= MAX_OPUS_INPUT_BYTES);

        let decoded = decode_opus_to_pcm(&opus_data).unwrap();
        assert!(!decoded.is_empty());
        assert!(decoded.len() / 2 <= MAX_DECODED_SAMPLES);
    }

    #[test]
    fn f10_prepare_voice_message_rejects_invalid_sample_rate_oversized_and_non_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing_path = dir.path().join("does-not-exist.pcm");

        // 1. Sample rate must be validated BEFORE touching the filesystem.
        let bad_rate = prepare_voice_message(missing_path.to_str().unwrap(), 44_099);
        assert!(matches!(
            bad_rate,
            Err(VoiceError::UnsupportedSampleRate(44_099))
        ));

        // 2. Opus standard 12_000 Hz sample rate must be accepted.
        let pcm_12k = generate_sine_pcm(440.0, 0.5, 12_000);
        let file_12k = write_pcm_file(&pcm_12k);
        let res_12k = prepare_voice_message(file_12k.path().to_str().unwrap(), 12_000)
            .expect("12 kHz valid PCM file should be accepted");
        assert!(!res_12k.opus_data.is_empty());

        // 3. Symlink to a valid PCM file must be rejected via symlink_metadata.
        #[cfg(unix)]
        {
            let link_path = dir.path().join("symlink.pcm");
            std::os::unix::fs::symlink(file_12k.path(), &link_path).unwrap();
            let link_err = prepare_voice_message(link_path.to_str().unwrap(), 12_000);
            assert!(
                matches!(link_err, Err(VoiceError::IoError(_))),
                "symlink must be rejected as non-regular file, got {link_err:?}"
            );
        }

        // 4. Directory path must be rejected.
        let dir_err = prepare_voice_message(dir.path().to_str().unwrap(), 48_000);
        assert!(matches!(dir_err, Err(VoiceError::IoError(_))));

        // 5. Oversized sparse file (> MAX_DURATION_SECS * sample_rate * 2 bytes) must fail with TooLong.
        let huge_path = dir.path().join("oversized.pcm");
        let huge_file = std::fs::File::create(&huge_path).unwrap();
        let max_bytes = MAX_DURATION_SECS * 48_000 * 2;
        huge_file.set_len(max_bytes + 2).unwrap();
        let huge_err = prepare_voice_message(huge_path.to_str().unwrap(), 48_000);
        assert!(
            matches!(huge_err, Err(VoiceError::TooLong)),
            "oversized PCM file must fail with TooLong, got {huge_err:?}"
        );
    }
}
