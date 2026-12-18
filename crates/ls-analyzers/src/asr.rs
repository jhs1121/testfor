use std::path::{Path, PathBuf};

use candle::{DType, Device, IndexOp, Tensor};
use candle_nn::ops::{log_softmax, softmax};
use candle_transformers::models::whisper::{self as whisper_model, audio, Config};
use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use tokenizers::Tokenizer;

use crate::result;

const MEL_FILTERS_80: &[u8] = include_bytes!("asr_melfilters.bytes");
const DEFAULT_MAX_FILE_SECONDS: u64 = 180;
const DEFAULT_MAX_TOTAL_SECONDS: u64 = 420;
const DEFAULT_MAX_FILES: usize = 8;

type AsrResult<T> = std::result::Result<T, String>;

fn asr_err<E: ToString>(e: E) -> String { e.to_string() }

#[derive(Clone, Copy)]
struct RuntimeCaps {
    max_file_seconds: u64,
    max_total_seconds: u64,
    max_files: usize,
    no_speech_threshold: f32,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn env_f32(name: &str, default: f32) -> f32 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn caps() -> RuntimeCaps {
    RuntimeCaps {
        max_file_seconds: env_u64("LS_ASR_MAX_FILE_SECONDS", DEFAULT_MAX_FILE_SECONDS),
        max_total_seconds: env_u64("LS_ASR_MAX_TOTAL_SECONDS", DEFAULT_MAX_TOTAL_SECONDS),
        max_files: env_usize("LS_ASR_MAX_FILES", DEFAULT_MAX_FILES),
        no_speech_threshold: env_f32("LS_ASR_NO_SPEECH_THRESHOLD", 0.92),
    }
}

fn first_existing(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn first_gguf(dir: &Path) -> Option<PathBuf> {
    if let Some(p) = first_existing(dir, &["model.gguf", "model-tiny-en-q80.gguf", "whisper-base.en-Q5_K_M.gguf"]) {
        return Some(p);
    }
    std::fs::read_dir(dir).ok()?.flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("gguf")).unwrap_or(false))
}

fn valid_model_dir(dir: &Path) -> bool {
    let config = first_existing(dir, &["config.json", "config-tiny-en.json"]);
    let tokenizer = first_existing(dir, &["tokenizer.json", "tokenizer-tiny-en.json"]);
    config.is_some() && tokenizer.is_some() && (first_gguf(dir).is_some() || dir.join("model.safetensors").is_file())
}

fn find_model_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(v) = std::env::var("LS_WHISPER_MODEL_DIR") { candidates.push(PathBuf::from(v)); }
    if let Ok(v) = std::env::var("LS_WHISPER_MODEL") {
        let p = PathBuf::from(v);
        if p.is_dir() { candidates.push(p.clone()); }
        if p.is_file() { if let Some(parent) = p.parent() { candidates.push(parent.to_path_buf()); } }
    }
    candidates.push(PathBuf::from("models/whisper-base-en-q5"));
    candidates.push(PathBuf::from("models/whisper"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("models/whisper-base-en-q5"));
            candidates.push(parent.join("models/whisper"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let base = PathBuf::from(home).join(".local/share/lovelyspark-clone");
        candidates.push(base.join("whisper-base-en-q5"));
        candidates.push(base.join("whisper"));
    }
    candidates.push(PathBuf::from("/usr/local/share/lovelyspark-clone/whisper-base-en-q5"));
    candidates.push(PathBuf::from("/usr/local/share/lovelyspark-clone/whisper"));
    candidates.into_iter().find(|p| valid_model_dir(p))
}

fn remap_llama_whisper_name(name: &str) -> Option<String> {
    if name.starts_with("model.") { return Some(name.to_string()); }
    match name {
        "enc.conv.0.weight" => return Some("model.encoder.conv1.weight".into()),
        "enc.conv.0.bias" => return Some("model.encoder.conv1.bias".into()),
        "enc.conv.1.weight" => return Some("model.encoder.conv2.weight".into()),
        "enc.conv.1.bias" => return Some("model.encoder.conv2.bias".into()),
        "enc.final_norm.weight" => return Some("model.encoder.layer_norm.weight".into()),
        "enc.final_norm.bias" => return Some("model.encoder.layer_norm.bias".into()),
        "dec.token_embd.weight" => return Some("model.decoder.embed_tokens.weight".into()),
        "dec.pos_emb.weight" => return Some("model.decoder.embed_positions.weight".into()),
        "dec.final_norm.weight" => return Some("model.decoder.layer_norm.weight".into()),
        "dec.final_norm.bias" => return Some("model.decoder.layer_norm.bias".into()),
        _ => {}
    }
    if let Some(rest) = name.strip_prefix("enc.blocks.") {
        if let Some((layer, part)) = rest.split_once('.') {
            let mapped = match part {
                "norm_attn.weight" => "self_attn_layer_norm.weight",
                "norm_attn.bias" => "self_attn_layer_norm.bias",
                "attn.q.weight" => "self_attn.q_proj.weight",
                "attn.q.bias" => "self_attn.q_proj.bias",
                "attn.k.weight" => "self_attn.k_proj.weight",
                "attn.v.weight" => "self_attn.v_proj.weight",
                "attn.v.bias" => "self_attn.v_proj.bias",
                "attn.out.weight" => "self_attn.out_proj.weight",
                "attn.out.bias" => "self_attn.out_proj.bias",
                "norm_ffn.weight" => "final_layer_norm.weight",
                "norm_ffn.bias" => "final_layer_norm.bias",
                "ffn.fc1.weight" => "fc1.weight",
                "ffn.fc1.bias" => "fc1.bias",
                "ffn.fc2.weight" => "fc2.weight",
                "ffn.fc2.bias" => "fc2.bias",
                _ => return None,
            };
            return Some(format!("model.encoder.layers.{layer}.{mapped}"));
        }
    }
    if let Some(rest) = name.strip_prefix("dec.blocks.") {
        if let Some((layer, part)) = rest.split_once('.') {
            let mapped = match part {
                "norm_self.weight" => "self_attn_layer_norm.weight",
                "norm_self.bias" => "self_attn_layer_norm.bias",
                "self_attn.q.weight" => "self_attn.q_proj.weight",
                "self_attn.q.bias" => "self_attn.q_proj.bias",
                "self_attn.k.weight" => "self_attn.k_proj.weight",
                "self_attn.v.weight" => "self_attn.v_proj.weight",
                "self_attn.v.bias" => "self_attn.v_proj.bias",
                "self_attn.out.weight" => "self_attn.out_proj.weight",
                "self_attn.out.bias" => "self_attn.out_proj.bias",
                "norm_cross.weight" => "encoder_attn_layer_norm.weight",
                "norm_cross.bias" => "encoder_attn_layer_norm.bias",
                "cross_attn.q.weight" => "encoder_attn.q_proj.weight",
                "cross_attn.q.bias" => "encoder_attn.q_proj.bias",
                "cross_attn.k.weight" => "encoder_attn.k_proj.weight",
                "cross_attn.v.weight" => "encoder_attn.v_proj.weight",
                "cross_attn.v.bias" => "encoder_attn.v_proj.bias",
                "cross_attn.out.weight" => "encoder_attn.out_proj.weight",
                "cross_attn.out.bias" => "encoder_attn.out_proj.bias",
                "norm_ffn.weight" => "final_layer_norm.weight",
                "norm_ffn.bias" => "final_layer_norm.bias",
                "ffn.fc1.weight" => "fc1.weight",
                "ffn.fc1.bias" => "fc1.bias",
                "ffn.fc2.weight" => "fc2.weight",
                "ffn.fc2.bias" => "fc2.bias",
                _ => return None,
            };
            return Some(format!("model.decoder.layers.{layer}.{mapped}"));
        }
    }
    None
}

fn load_quantized_varbuilder(path: &Path, device: &Device) -> AsrResult<(candle_transformers::quantized_var_builder::VarBuilder, Option<Vec<f32>>)> {
    use candle::quantized::gguf_file;
    let mut file = std::fs::File::open(path).map_err(asr_err)?;
    let content = gguf_file::Content::read(&mut file).map_err(asr_err)?;
    if content.tensor_infos.contains_key("model.encoder.conv1.weight") {
        drop(file);
        return candle_transformers::quantized_var_builder::VarBuilder::from_gguf(path, device).map(|vb|(vb,None)).map_err(asr_err);
    }
    if !content.tensor_infos.contains_key("enc.conv.0.weight") {
        return Err("unrecognized whisper GGUF tensor layout".into());
    }
    let mut tensors = Vec::new();
    let mut mel_filters = None;
    for name in content.tensor_infos.keys() {
        if name == "frontend.mel_filterbank" {
            if let Ok(tensor) = content.tensor(&mut file, name, device) {
                if tensor.shape().dims() == [80usize, 201usize] {
                    if let Ok(raw) = tensor.data() {
                        let vals = raw.chunks_exact(4).map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect::<Vec<_>>();
                        if vals.len() == 80 * 201 { mel_filters = Some(vals); }
                    }
                }
            }
        }
        if let Some(mapped) = remap_llama_whisper_name(name) {
            let tensor = content.tensor(&mut file, name, device).map_err(asr_err)?;
            tensors.push((mapped, tensor));
        }
    }
    let refs = tensors.iter().map(|(n, t)| (n.as_str(), t)).collect::<Vec<_>>();
    let mut out = std::io::Cursor::new(Vec::new());
    gguf_file::write(&mut out, &[], &refs).map_err(asr_err)?;
    candle_transformers::quantized_var_builder::VarBuilder::from_gguf_buffer(&out.into_inner(), device).map(|vb|(vb,mel_filters)).map_err(asr_err)
}

enum ModelWeights {
    Normal(whisper_model::model::Whisper),
    Quantized(whisper_model::quantized_model::Whisper),
}

impl ModelWeights {
    fn encoder_forward(&mut self, mel: &Tensor) -> AsrResult<Tensor> {
        match self {
            Self::Normal(m) => m.encoder.forward(mel, true).map_err(asr_err),
            Self::Quantized(m) => m.encoder.forward(mel, true).map_err(asr_err),
        }
    }
    fn decoder_forward(&mut self, tokens: &Tensor, features: &Tensor, first: bool) -> AsrResult<Tensor> {
        match self {
            Self::Normal(m) => m.decoder.forward(tokens, features, first).map_err(asr_err),
            Self::Quantized(m) => m.decoder.forward(tokens, features, first).map_err(asr_err),
        }
    }
    fn decoder_final_linear(&mut self, hidden: &Tensor) -> AsrResult<Tensor> {
        match self {
            Self::Normal(m) => m.decoder.final_linear(hidden).map_err(asr_err),
            Self::Quantized(m) => m.decoder.final_linear(hidden).map_err(asr_err),
        }
    }
}

struct WhisperEngine {
    model: ModelWeights,
    tokenizer: Tokenizer,
    config: Config,
    device: Device,
    suppress: Vec<u32>,
    sot: u32,
    eot: u32,
    transcribe: u32,
    no_timestamps: u32,
    no_speech: u32,
    mel_filters: Vec<f32>,
}

fn token_id(tokenizer: &Tokenizer, token: &str) -> AsrResult<u32> {
    tokenizer.token_to_id(token).ok_or_else(|| format!("missing tokenizer token {token}"))
}

impl WhisperEngine {
    fn load(dir: &Path) -> AsrResult<Self> {
        let device = Device::Cpu;
        let config_path = first_existing(dir, &["config.json", "config-tiny-en.json"])
            .ok_or_else(|| format!("no Whisper config.json in {}", dir.display()))?;
        let tokenizer_path = first_existing(dir, &["tokenizer.json", "tokenizer-tiny-en.json"])
            .ok_or_else(|| format!("no Whisper tokenizer.json in {}", dir.display()))?;
        let config: Config = serde_json::from_str(&std::fs::read_to_string(config_path).map_err(asr_err)?).map_err(asr_err)?;
        let tokenizer = Tokenizer::from_file(tokenizer_path).map_err(asr_err)?;
        let mut mel_filters = Vec::new();
        let model = if let Some(gguf) = first_gguf(dir) {
            let (vb, model_filters) = load_quantized_varbuilder(&gguf, &device)?;
            if let Some(v) = model_filters { mel_filters = v; }
            ModelWeights::Quantized(whisper_model::quantized_model::Whisper::load(&vb, config.clone()).map_err(asr_err)?)
        } else {
            let weights = dir.join("model.safetensors");
            if !weights.is_file() { return Err(format!("no model.gguf/model.safetensors in {}", dir.display())); }
            let vb = unsafe { candle_nn::VarBuilder::from_mmaped_safetensors(&[weights], DType::F32, &device).map_err(asr_err)? };
            ModelWeights::Normal(whisper_model::model::Whisper::load(&vb, config.clone()).map_err(asr_err)?)
        };
        let suppress = config.suppress_tokens.clone();
        let sot = token_id(&tokenizer, whisper_model::SOT_TOKEN)?;
        let eot = token_id(&tokenizer, whisper_model::EOT_TOKEN)?;
        let transcribe = token_id(&tokenizer, whisper_model::TRANSCRIBE_TOKEN)?;
        let no_timestamps = token_id(&tokenizer, whisper_model::NO_TIMESTAMPS_TOKEN)?;
        let no_speech = whisper_model::NO_SPEECH_TOKENS.iter().find_map(|t| token_id(&tokenizer, t).ok()).unwrap_or(no_timestamps + 1);
        if mel_filters.len() != 80 * 201 {
            mel_filters = vec![0f32; MEL_FILTERS_80.len() / 4];
            <byteorder::LittleEndian as byteorder::ByteOrder>::read_f32_into(MEL_FILTERS_80, &mut mel_filters);
        }
        Ok(Self { model, tokenizer, config, device, suppress, sot, eot, transcribe, no_timestamps, no_speech, mel_filters })
    }

    fn decode30(&mut self, mel: &Tensor, no_speech_threshold: f32) -> AsrResult<(String, f32, f32)> {
        let features = self.model.encoder_forward(mel)?;
        let mut tokens = vec![self.sot, self.transcribe, self.no_timestamps];
        let max_tokens = self.config.max_target_positions / 2;
        let mut logprob_sum = 0f32;
        let mut logprob_count = 0usize;
        let mut no_speech_prob = 0f32;
        for step in 0..max_tokens {
            let tokens_t = Tensor::new(tokens.as_slice(), &self.device).map_err(asr_err)?.unsqueeze(0).map_err(asr_err)?;
            let hidden = self.model.decoder_forward(&tokens_t, &features, step == 0)?;
            if step == 0 {
                if let Ok(first_logits) = self.model.decoder_final_linear(&hidden.i(..1).map_err(asr_err)?) {
                    if let Ok(first_logits) = first_logits.i(0).and_then(|x| x.i(0)) {
                        if let Ok(p) = softmax(&first_logits, 0).and_then(|p| p.i(self.no_speech as usize)).and_then(|x| x.to_scalar::<f32>()) {
                            no_speech_prob = p;
                            if p > no_speech_threshold {
                                return Ok((String::new(), p, 0.0));
                            }
                        }
                    }
                }
            }
            let seq_len = hidden.dim(1).map_err(asr_err)?;
            let logits = self.model.decoder_final_linear(&hidden.i((..1, seq_len - 1..)).map_err(asr_err)?)
                .map_err(asr_err)?.i(0).map_err(asr_err)?.i(0).map_err(asr_err)?;
            let mut vals = logits.to_vec1::<f32>().map_err(asr_err)?;
            for bad in self.suppress.iter().copied().chain([self.no_timestamps]) {
                if let Some(v) = vals.get_mut(bad as usize) { *v = f32::NEG_INFINITY; }
            }
            for (i, v) in vals.iter_mut().enumerate() {
                if i as u32 >= self.no_timestamps { *v = f32::NEG_INFINITY; }
            }
            let next = vals.iter().enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map(|x| x.0 as u32)
                .ok_or_else(|| "empty logits".to_string())?;
            if next == self.eot { break; }
            if let Ok(lp) = log_softmax(&logits, 0).and_then(|x| x.i(next as usize)).and_then(|x| x.to_scalar::<f32>()) {
                logprob_sum += lp;
                logprob_count += 1;
            }
            tokens.push(next);
        }
        let text = self.tokenizer.decode(&tokens, true).map_err(asr_err)?;
        let avg_logprob = if logprob_count > 0 { logprob_sum / logprob_count as f32 } else { 0.0 };
        Ok((text, no_speech_prob, avg_logprob))
    }

    fn transcribe_pcm(&mut self, pcm: &[f32], cap: RuntimeCaps) -> AsrResult<TranscriptInfo> {
        if pcm.len() < 400 { return Ok(TranscriptInfo::default()); }
        let mel = audio::pcm_to_mel(&self.config, pcm, &self.mel_filters);
        let frames = mel.len() / self.config.num_mel_bins;
        let full = Tensor::from_vec(mel, (1, self.config.num_mel_bins, frames), &self.device).map_err(asr_err)?;
        let mut text = String::new();
        let mut worst_logprob = 0f32;
        let mut max_no_speech = 0f32;
        let mut chunks = 0usize;
        let mut pos = 0usize;
        while pos < frames {
            let take = (frames - pos).min(whisper_model::N_FRAMES);
            if take < 50 { break; }
            let seg = full.narrow(2, pos, take).map_err(asr_err)?;
            let (part, no_speech, avg_logprob) = self.decode30(&seg, cap.no_speech_threshold)?;
            chunks += 1;
            max_no_speech = max_no_speech.max(no_speech);
            if !part.trim().is_empty() {
                if !text.is_empty() { text.push(' '); }
                text.push_str(part.trim());
                if worst_logprob == 0.0 { worst_logprob = avg_logprob; } else { worst_logprob = worst_logprob.min(avg_logprob); }
            }
            pos += take;
        }
        Ok(TranscriptInfo { text: normalize_spaces(&text), chunks, max_no_speech, worst_logprob })
    }
}

#[derive(Default)]
struct TranscriptInfo {
    text: String,
    chunks: usize,
    max_no_speech: f32,
    worst_logprob: f32,
}

fn normalize_spaces(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn read_wav_mono16(path: &Path) -> AsrResult<(Vec<f32>, u32)> {
    let data = std::fs::read(path).map_err(asr_err)?;
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" { return Err("not a RIFF/WAVE file".into()); }
    let mut pos = 12usize;
    let mut fmt = None;
    let mut pcm = None;
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if pos + len > data.len() { break; }
        if id == b"fmt " && len >= 16 { fmt = Some(data[pos..pos + len].to_vec()); }
        if id == b"data" { pcm = Some(data[pos..pos + len].to_vec()); }
        pos += len + (len & 1);
    }
    let fmt = fmt.ok_or_else(|| "WAV fmt chunk missing".to_string())?;
    let pcm = pcm.ok_or_else(|| "WAV data chunk missing".to_string())?;
    let format = u16::from_le_bytes([fmt[0], fmt[1]]);
    let channels = u16::from_le_bytes([fmt[2], fmt[3]]) as usize;
    let rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
    let bits = u16::from_le_bytes([fmt[14], fmt[15]]) as usize;
    if channels == 0 || rate == 0 { return Err("invalid WAV format".into()); }
    let frame_bytes = channels.saturating_mul(bits / 8).max(1);
    let frames = pcm.len() / frame_bytes;
    let mut out = Vec::with_capacity(frames);
    for frame in 0..frames {
        let base = frame * frame_bytes;
        let mut sum = 0f32;
        for ch in 0..channels {
            let off = base + ch * (bits / 8);
            let v = match (format, bits) {
                (1, 8) => (pcm.get(off).copied().unwrap_or(128) as f32 - 128.0) / 128.0,
                (1, 16) => i16::from_le_bytes([pcm[off], pcm[off + 1]]) as f32 / 32768.0,
                (1, 24) => {
                    let b = [pcm[off], pcm[off + 1], pcm[off + 2]];
                    let x = ((b[2] as i32) << 16) | ((b[1] as i32) << 8) | b[0] as i32;
                    let x = if x & 0x800000 != 0 { x | !0xffffff } else { x };
                    x as f32 / 8388608.0
                }
                (1, 32) => i32::from_le_bytes(pcm[off..off + 4].try_into().unwrap()) as f32 / 2147483648.0,
                (3, 32) => f32::from_le_bytes(pcm[off..off + 4].try_into().unwrap()),
                _ => return Err(format!("unsupported WAV format={format} bits={bits}")),
            };
            sum += v;
        }
        out.push((sum / channels as f32).clamp(-1.0, 1.0));
    }
    Ok((out, rate))
}

fn resample_linear(input: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to { return input.to_vec(); }
    if input.is_empty() || from == 0 { return Vec::new(); }
    let outlen = (input.len() as u64 * to as u64 / from as u64) as usize;
    let mut out = Vec::with_capacity(outlen);
    for i in 0..outlen {
        let x = i as f64 * from as f64 / to as f64;
        let idx = x.floor() as usize;
        let frac = (x - idx as f64) as f32;
        let a = input.get(idx).copied().unwrap_or(0.0);
        let b = input.get(idx + 1).copied().unwrap_or(a);
        out.push(a * (1.0 - frac) + b * frac);
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AtomKind { Word, Char, Symbol, Prefix }

fn letter_homophone(t: &str) -> Option<&'static str> {
    Some(match t {
        "alpha" | "alfa" => "a", "bravo" => "b", "charlie" => "c", "delta" => "d", "echo" => "e",
        "foxtrot" => "f", "golf" => "g", "hotel" => "h", "india" => "i", "juliet" => "j",
        "kilo" => "k", "lima" => "l", "mike" => "m", "november" => "n", "oscar" => "o",
        "papa" => "p", "quebec" => "q", "romeo" => "r", "sierra" => "s", "tango" => "t",
        "uniform" => "u", "victor" => "v", "whiskey" => "w", "xray" | "x-ray" => "x",
        "yankee" => "y", "zulu" => "z",
        "a" | "ay" => "a", "bee" | "be" => "b", "see" | "sea" | "cee" => "c", "dee" => "d",
        "e" => "e", "eff" | "ef" => "f", "gee" => "g", "aitch" | "h" => "h", "eye" | "i" => "i",
        "jay" => "j", "kay" => "k", "el" | "ell" => "l", "em" | "me" => "m", "en" => "n",
        "oh" | "o" => "o", "pee" => "p", "cue" | "queue" => "q", "are" | "ar" => "r",
        "es" => "s", "tee" | "tea" => "t", "you" => "u", "vee" | "v" => "v",
        "doubleyou" => "w", "ex" => "x", "why" => "y", "zee" | "zed" => "z",
        _ => return None,
    })
}

fn digit_homophone(t: &str) -> Option<&'static str> {
    Some(match t {
        "zero" => "0", "one" | "won" => "1", "two" | "to" | "too" => "2", "three" => "3",
        "four" | "for" => "4", "five" => "5", "six" => "6", "seven" => "7", "eight" | "ate" => "8",
        "nine" => "9", _ => return None,
    })
}

fn common_prefix(t: &str) -> Option<&'static str> {
    Some(match t {
        "secon" | "seccon" => "SECCON", "htb" => "HTB", "hacktm" => "HackTM",
        "picoctf" => "picoCTF", "maloy" => "MALOY", "kernel" => "kernel", "ctf" => "CTF",
        "uiuctf" => "uiuctf", "aprk" => "APRK", _ => return None,
    })
}

fn filler_word(t: &str) -> bool {
    matches!(t, "the"|"is"|"in"|"it"|"its"|"it's"|"please"|"press"|"listen"|"to"|"of"|"for"|"and"|"only"|"capital"|"uppercase"|"upper"|"lowercase"|"lower"|"letters"|"letter"|"no"|"space"|"spaces"|"use"|"used"|"thank"|"you"|"edit"|"exit"|"this"|"that"|"are"|"there"|"with")
}

fn edit_distance_leq(a: &str, b: &str, max_cost: usize) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.chars().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        if cur.iter().all(|x| *x > max_cost) { return max_cost + 1; }
        prev = cur;
    }
    prev[b.len()]
}

fn fused_nato_chars(word: &str) -> Option<String> {
    if word.len() < 5 || word.len() > 18 || !word.bytes().all(|c| c.is_ascii_lowercase()) { return None; }
    const NATO: [(&str, char); 26] = [
        ("alpha", 'a'), ("bravo", 'b'), ("charlie", 'c'), ("delta", 'd'), ("echo", 'e'),
        ("foxtrot", 'f'), ("golf", 'g'), ("hotel", 'h'), ("india", 'i'), ("juliet", 'j'),
        ("kilo", 'k'), ("lima", 'l'), ("mike", 'm'), ("november", 'n'), ("oscar", 'o'),
        ("papa", 'p'), ("quebec", 'q'), ("romeo", 'r'), ("sierra", 's'), ("tango", 't'),
        ("uniform", 'u'), ("victor", 'v'), ("whiskey", 'w'), ("xray", 'x'), ("yankee", 'y'), ("zulu", 'z'),
    ];
    let n = word.len();
    let bytes = word.as_bytes();
    let mut dp = vec![(usize::MAX / 2, String::new()); n + 1];
    dp[0] = (0, String::new());
    for i in 0..n {
        if dp[i].0 >= usize::MAX / 2 { continue; }
        for (name, ch) in NATO {
            let end = i + name.len();
            if end <= n {
                let segment = std::str::from_utf8(&bytes[i..end]).ok()?;
                let cost = edit_distance_leq(segment, name, 1);
                if cost <= 1 {
                    let total = dp[i].0 + cost;
                    if total < dp[end].0 {
                        let mut out = dp[i].1.clone();
                        out.push(ch);
                        dp[end] = (total, out);
                    }
                }
            }
        }
    }
    let (cost, out) = &dp[n];
    if !out.is_empty() && *cost <= (n / 5).max(1) { Some(out.clone()) } else { None }
}

fn spoken_atoms(text: &str) -> Vec<(String, AtomKind)> {
    let re = regex::Regex::new(r"[A-Za-z0-9]+(?:'[a-z]+)?|[-_]+").unwrap();
    let toks = re.find_iter(&text.to_ascii_lowercase()).map(|m| m.as_str().to_string()).collect::<Vec<_>>();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let t = toks[i].as_str();
        let n = toks.get(i + 1).map(|x| x.as_str()).unwrap_or("");
        let braceish = matches!(n, "brace" | "braces" | "bracket" | "brackets" | "race" | "races" | "raise" | "curly");
        if matches!(t, "open" | "left" | "opening") && braceish {
            out.push(("{".into(), AtomKind::Symbol)); i += 2; continue;
        }
        if matches!(t, "close" | "closed" | "right" | "closing") && braceish {
            out.push(("}".into(), AtomKind::Symbol)); i += 2; continue;
        }
        if t == "underscore" || t == "lowline" || (t == "under" && n == "score") {
            i += if t == "under" { 2 } else { 1 };
            out.push(("_".into(), AtomKind::Symbol)); continue;
        }
        if matches!(t, "dash" | "hyphen" | "minus") {
            out.push(("-".into(), AtomKind::Symbol)); i += 1; continue;
        }
        if t == "flag" {
            out.push(("flag".into(), AtomKind::Word)); i += 1; continue;
        }
        if let Some(v) = common_prefix(t) {
            out.push((v.into(), AtomKind::Prefix)); i += 1; continue;
        }
        if let Some(v) = letter_homophone(t) {
            out.push((v.into(), AtomKind::Char)); i += 1; continue;
        }
        if let Some(v) = digit_homophone(t) {
            out.push((v.into(), AtomKind::Char)); i += 1; continue;
        }
        if t.bytes().all(|c| c.is_ascii_digit()) {
            out.push((t.into(), AtomKind::Char)); i += 1; continue;
        }
        if t.len() == 1 && t.bytes().all(|c| c.is_ascii_lowercase()) {
            out.push((t.into(), AtomKind::Char)); i += 1; continue;
        }
        if let Some(chars) = fused_nato_chars(t) {
            for ch in chars.chars() { out.push((ch.to_string(), AtomKind::Char)); }
            i += 1; continue;
        }
        out.push((t.into(), AtomKind::Word)); i += 1;
    }
    out
}

pub fn spoken_flag_candidates(text: &str) -> Vec<String> {
    let atoms = spoken_atoms(text);
    let mut out = Vec::new();
    for i in 0..atoms.len() {
        if atoms[i].0 != "flag" { continue; }
        let mut openi = None;
        for j in i + 1..atoms.len().min(i + 35) {
            if atoms[j].0 == "{" { openi = Some(j); break; }
        }
        let Some(openi) = openi else { continue };
        // If a later explicit "flag" keyword introduces the brace, use that later
        // occurrence rather than absorbing menu/instruction digits into this prefix.
        if (i + 1..openi).any(|j| atoms[j].0 == "flag") { continue; }
        let mut closei = None;
        for j in openi + 1..atoms.len().min(openi + 90) {
            if atoms[j].0 == "}" { closei = Some(j); break; }
        }
        let Some(closei) = closei else { continue };

        let mut prefix = String::new();
        let mut k = openi;
        while k > i + 1 {
            k -= 1;
            let (v, kind) = &atoms[k];
            if v == "flag" { if prefix.is_empty() { prefix = "flag".into(); } break; }
            if *kind == AtomKind::Prefix {
                prefix = if prefix.is_empty() { v.clone() } else { format!("{v}{prefix}") };
                break;
            }
            if *kind == AtomKind::Char {
                prefix = format!("{v}{prefix}");
                continue;
            }
            if *kind == AtomKind::Word && filler_word(v) { break; }
            break;
        }
        if prefix.is_empty() {
            // A single unrecognized event-name word immediately before the brace is
            // still useful (for example an event prefix Whisper heard as one word).
            if openi > i + 1 {
                let (v, kind) = &atoms[openi - 1];
                if *kind == AtomKind::Word && !filler_word(v) && v.len() >= 2 && v.len() <= 12 && v.bytes().all(|c| c.is_ascii_alphanumeric()) {
                    prefix = v.clone();
                }
            }
        }
        if prefix.is_empty() { prefix = "flag".into(); }
        if prefix.len() > 12 { continue; }
        let inner = atoms[openi + 1..closei].iter()
            .filter(|(v, kind)| *kind == AtomKind::Char || *kind == AtomKind::Symbol)
            .filter(|(v, _)| v != "flag")
            .map(|(v, _)| v.as_str())
            .collect::<String>();
        if inner.len() < 4 { continue; }
        let lower_text = text.to_ascii_lowercase();
        let wants_upper = lower_text.contains("capital") || lower_text.contains("uppercase") || lower_text.contains("upper case");
        let wants_lower = lower_text.contains("lowercase") || lower_text.contains("lower case");
        let prefix_out = if prefix.bytes().all(|c| c.is_ascii_lowercase()) && prefix.len() <= 8 && prefix != "flag" {
            prefix.to_ascii_uppercase()
        } else { prefix };
        let variants: Vec<String> = if wants_upper {
            vec![format!("{}{{{}}}", prefix_out.to_ascii_uppercase(), inner.to_ascii_uppercase())]
        } else if wants_lower {
            vec![format!("{}{{{}}}", prefix_out, inner.to_ascii_lowercase())]
        } else {
            vec![
                format!("{}{{{}}}", prefix_out, inner.to_ascii_lowercase()),
                format!("{}{{{}}}", prefix_out.to_ascii_uppercase(), inner.to_ascii_uppercase()),
            ]
        };
        for candidate in variants {
            if !out.contains(&candidate) { out.push(candidate); }
        }
    }
    out
}

fn wav_candidate(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".wav") { return false; }
    // Already-demodulated modem/tone derivatives are machine signals, not speech.
    // Transcribing them only burns CPU and creates hallucinated text.
    !(lower.contains("decoded_wav") || lower.contains("_morse") || lower.contains("_dtmf") || lower.contains("_ffsk") || lower.contains("_bell103") || lower.contains("modem"))
}

pub struct SpeechAsrAnalyzer;

impl crate::PcapAnalyzer for SpeechAsrAnalyzer {
    fn meta(&self) -> AnalyzerMeta {
        AnalyzerMeta {
            id: "speech_asr",
            name: "离线语音识别",
            group: AnalyzerGroup::Media,
            description: "使用本地 Whisper 模型离线转写 RTP/音频 artifact，并解析口述字符、NATO 字母表、括号与大小写提示来还原 flag；分析过程不联网",
            default_enabled: true,
            heavy: true,
        }
    }

    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut res = result("speech_asr", json!({}), json!({}));
        if std::env::var("LS_ASR").ok().map(|v| v == "0" || v.eq_ignore_ascii_case("false")).unwrap_or(false) {
            res.data["status"] = json!("disabled");
            return Ok(res);
        }
        let Some(model_dir) = find_model_dir() else {
            res.data["status"] = json!("model_not_provisioned");
            res.data["summary"] = json!("Offline Whisper model not provisioned; audio artifacts were not transcribed");
            res.data["provisioning"] = json!("Set LS_WHISPER_MODEL_DIR or run ls-cli download-asr-model; analysis itself never downloads and remains offline");
            return Ok(res);
        };
        let artifacts_json = db.query_artifacts(session_id, None)?;
        let mut wavs = Vec::new();
        if let Some(arr) = artifacts_json["artifacts"].as_array() {
            for a in arr {
                let name = a["name"].as_str().unwrap_or("");
                let path = a["storage_path"].as_str().unwrap_or("");
                if wav_candidate(name) && !path.is_empty() {
                    wavs.push((name.to_string(), PathBuf::from(path)));
                }
            }
        }
        if wavs.is_empty() {
            res.data["status"] = json!("no_audio");
            res.data["model_dir"] = json!(model_dir.display().to_string());
            return Ok(res);
        }
        wavs.sort();
        let cap = caps();
        let mut engine = match WhisperEngine::load(&model_dir) {
            Ok(v) => v,
            Err(e) => {
                res.warnings.push(format!("failed to load offline Whisper model: {e}"));
                res.data["status"] = json!("model_load_failed");
                res.data["model_dir"] = json!(model_dir.display().to_string());
                return Ok(res);
            }
        };
        let mut transcribed = 0usize;
        let mut skipped = 0usize;
        let mut total_seconds = 0u64;
        let mut transcripts = Vec::new();
        let mut all_candidates = Vec::new();
        for (name, path) in wavs.into_iter().take(cap.max_files) {
            let Ok((pcm, rate)) = read_wav_mono16(&path) else { skipped += 1; continue };
            let seconds = (pcm.len() as u64).div_ceil(rate.max(1) as u64);
            if seconds > cap.max_file_seconds || total_seconds.saturating_add(seconds) > cap.max_total_seconds {
                skipped += 1;
                continue;
            }
            total_seconds = total_seconds.saturating_add(seconds);
            let pcm16 = resample_linear(&pcm, rate, whisper_model::SAMPLE_RATE as u32);
            match engine.transcribe_pcm(&pcm16, cap) {
                Ok(info) if !info.text.is_empty() => {
                    transcribed += 1;
                    let candidates = spoken_flag_candidates(&info.text);
                    for c in &candidates {
                        if !all_candidates.contains(c) { all_candidates.push(c.clone()); }
                    }
                    let stem = Path::new(&name).file_stem().and_then(|x| x.to_str()).unwrap_or("speech");
                    let mut content = format!("source: {name}\ntranscript: {}\n", info.text);
                    if !candidates.is_empty() {
                        content.push_str("spoken_flag_candidates:\n");
                        for c in &candidates { content.push_str(c); content.push('\n'); }
                    }
                    let aname = format!("{stem}.transcript.txt");
                    let _ = db.store_file_artifact(session_id, "speech_asr/transcript", &aname, Some("text/plain"), content.as_bytes(), json!({"source_artifact":name,"offline":true}));
                    transcripts.push(json!({
                        "source": name,
                        "transcript": info.text,
                        "spoken_flag_candidates": candidates,
                        "chunks": info.chunks,
                        "seconds": seconds,
                        "max_no_speech_probability": info.max_no_speech,
                        "worst_average_logprob": info.worst_logprob,
                    }));
                }
                Ok(_) => { skipped += 1; }
                Err(e) => {
                    skipped += 1;
                    if res.warnings.len() < 4 { res.warnings.push(format!("{name}: ASR failed: {e}")); }
                }
            }
        }
        res.summary = json!({"transcribed":transcribed,"spoken_flag_candidates":all_candidates.len()});
        res.data["status"] = json!(if transcribed > 0 { "transcribed" } else { "no_speech_recognized" });
        res.data["model_dir"] = json!(model_dir.display().to_string());
        res.data["model"] = json!("local Whisper (offline)");
        res.data["wav_files_seen"] = json!(transcribed + skipped);
        res.data["wav_files_transcribed"] = json!(transcribed);
        res.data["wav_files_skipped"] = json!(skipped);
        res.data["seconds_transcribed"] = json!(total_seconds);
        res.data["transcripts"] = json!(transcripts);
        res.data["spoken_flag_candidates"] = json!(all_candidates);
        res.data["runtime_network"] = json!("none; model files must already be provisioned locally");
        res.data["caps"] = json!({"max_file_seconds":cap.max_file_seconds,"max_total_seconds":cap.max_total_seconds,"max_files":cap.max_files});
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::{fused_nato_chars, spoken_flag_candidates};

    #[test]
    fn parses_seccon_voicemail_spelling() {
        let text = "Hi, this is Econaimi Ardermis. Please press 1 to listen to the flag. Press 9 to edit the flag in SECON Open Race 9 0 0 1 I V R Close Race. Only Capital Netan. No space in our hoon. Thank you.";
        assert!(spoken_flag_candidates(text).contains(&"SECCON{9001IVR}".to_string()));
    }

    #[test]
    fn parses_nato_spoken_flag() {
        let text = "The flag is flag open brace alpha bravo underscore one two three close brace";
        assert!(spoken_flag_candidates(text).contains(&"flag{ab_123}".to_string()));
    }

    #[test]
    fn parses_fused_nato_words() {
        assert_eq!(fused_nato_chars("alphabrovo"), Some("ab".into()));
        let text = "The flag is flag open brace alphabrovo underscore 123 close brace";
        assert!(spoken_flag_candidates(text).contains(&"flag{ab_123}".to_string()));
    }

    #[test]
    fn lower_case_instruction_controls_candidate_case() {
        let text = "the flag is flag left brace victor oscar india papa right brace lowercase letters";
        let got = spoken_flag_candidates(text);
        assert!(got.contains(&"flag{voip}".to_string()));
    }
}
