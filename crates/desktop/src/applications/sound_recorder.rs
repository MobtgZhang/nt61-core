use alloc::vec::Vec;

const SAMPLE_RATE: u32 = 48_000;
const CHANNELS: u16 = 2;
const FRAME_BYTES: usize = CHANNELS as usize * 2;
const HEADER_BYTES: usize = 44;
const MAX_PCM: usize = nt61_abi::desktop_bridge::MAX_TRANSFER - HEADER_BYTES;
const POLL_MS: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Start,
    Stop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recorder {
    pcm: Vec<u8>,
    pub running: bool,
    next_poll: u64,
    pub level: u16,
}

impl Recorder {
    pub fn has_audio(&self) -> bool {
        !self.pcm.is_empty()
    }

    pub fn duration(&self) -> usize {
        self.pcm.len() / FRAME_BYTES / SAMPLE_RATE as usize
    }

    pub fn start(&mut self, now: u64) -> Result<(), u32> {
        crate::platform::services::recording("start")?;
        self.pcm.clear();
        self.level = 0;
        self.running = true;
        self.next_poll = now.saturating_add(POLL_MS);
        Ok(())
    }

    pub fn poll(&mut self, now: u64) -> Option<Result<bool, u32>> {
        if !self.running || now < self.next_poll {
            return None;
        }
        self.next_poll = now.saturating_add(POLL_MS);
        Some(self.read())
    }

    pub fn finish(&mut self) -> Result<bool, u32> {
        let read = if self.running { self.read() } else { Ok(false) };
        self.stop();
        read
    }

    fn stop(&mut self) {
        if self.running {
            let _ = crate::platform::services::recording("stop");
            self.running = false;
        }
        self.level = 0;
    }

    pub fn clear(&mut self) {
        self.stop();
        self.pcm.clear();
    }

    fn read(&mut self) -> Result<bool, u32> {
        let data = match crate::platform::services::recording("read") {
            Ok(data) => data,
            Err(status) => {
                self.stop();
                return Err(status);
            }
        };
        let remaining = MAX_PCM - self.pcm.len();
        let bytes = remaining.min(data.len()) / FRAME_BYTES * FRAME_BYTES;
        let previous_level = self.level;
        let previous_duration = self.duration();
        let data = &data[..bytes];
        self.level = data
            .chunks_exact(2)
            .map(|v| i16::from_le_bytes([v[0], v[1]]).unsigned_abs())
            .max()
            .unwrap_or(0)
            / 1024;
        self.pcm.extend_from_slice(data);
        if self.pcm.len() == MAX_PCM {
            self.stop();
        }
        Ok(!self.running || self.level != previous_level || self.duration() != previous_duration)
    }

    pub fn wav(&self) -> Option<Vec<u8>> {
        if self.running || !self.has_audio() {
            return None;
        }
        let length = self.pcm.len() as u32;
        let mut bytes = Vec::with_capacity(HEADER_BYTES + length as usize);
        bytes.extend_from_slice(b"RIFF");
        bytes.extend_from_slice(&(36 + length).to_le_bytes());
        bytes.extend_from_slice(b"WAVEfmt ");
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&CHANNELS.to_le_bytes());
        bytes.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
        bytes.extend_from_slice(&(SAMPLE_RATE * FRAME_BYTES as u32).to_le_bytes());
        bytes.extend_from_slice(&(FRAME_BYTES as u16).to_le_bytes());
        bytes.extend_from_slice(&16u16.to_le_bytes());
        bytes.extend_from_slice(b"data");
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&self.pcm);
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_capture_frames_with_an_interoperable_pcm_header() {
        let recorder = Recorder {
            pcm: alloc::vec![0, 128, 255, 127],
            ..Recorder::default()
        };
        let bytes = recorder.wav().unwrap();
        assert_eq!(&bytes[..12], b"RIFF\x28\0\0\0WAVE");
        assert_eq!(&bytes[20..24], &[1, 0, 2, 0]);
        assert_eq!(&bytes[24..28], &48_000u32.to_le_bytes());
        assert_eq!(&bytes[36..], b"data\x04\0\0\0\0\x80\xFF\x7F");
        assert!(Recorder::default().wav().is_none());
    }
}
