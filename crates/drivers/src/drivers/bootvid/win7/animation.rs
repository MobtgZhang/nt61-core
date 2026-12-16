//! Rasterizes the English Windows 7 SP1 boot artwork into a BGRX surface.

pub const FADE_MS: u32 = 240;
pub const FRAME_INTERVAL_MS: u64 = 33;
const SOURCE_FRAME_MS: u32 = 80;
const FIRST_PULSE_FRAME: usize = 60;
const FRAME_COUNT: usize = 105;
const ACTIVITY: &[u8] = include_bytes!("../assets/activity.bgr");
const STARTING: &[u8; 186 * 24] = include_bytes!("../assets/starting.alpha");
const COPYRIGHT: &[u8; 162 * 15] = include_bytes!("../assets/copyright.alpha");

/// Center the English SP1 1024×768 reference canvas in the output.
#[derive(Clone, Copy)]
struct Canvas {
    width: usize,
    height: usize,
    left: usize,
    top: usize,
}

impl Canvas {
    fn new(width: usize, height: usize) -> Self {
        let canvas_width = width.min(height * 1024 / 768);
        let canvas_height = height.min(width * 768 / 1024);
        Self {
            width: canvas_width,
            height: canvas_height,
            left: (width - canvas_width) / 2,
            top: (height - canvas_height) / 2,
        }
    }

    fn point(self, x: usize, y: usize) -> (usize, usize) {
        (self.left + x * self.width / 1024, self.top + y * self.height / 768)
    }
}

pub fn render(pixels: &mut [u32], width: usize, height: usize, elapsed: u32, fade_ms: u32) {
    render_region(pixels, (width, height), (0, 0, width, height), elapsed, fade_ms);
}

/// Bounds of the artwork and labels within the otherwise black frame.
pub fn artwork_region(width: usize, height: usize) -> (usize, usize, usize, usize) {
    let canvas = Canvas::new(width, height);
    let (left, top) = canvas.point(412, 284);
    let (right, bottom) = canvas.point(612, 735);
    (left, top, right - left, bottom - top)
}

pub fn render_region(
    pixels: &mut [u32],
    screen: (usize, usize),
    region: (usize, usize, usize, usize),
    elapsed: u32,
    fade_ms: u32,
) {
    pixels.fill(0);
    if region.2 == 0 || region.3 == 0 || fade_ms >= FADE_MS {
        return;
    }
    let mut frame = Frame {
        pixels,
        canvas: Canvas::new(screen.0, screen.1),
        region,
        opacity: FADE_MS - fade_ms,
    };

    // The installed SP1 guest wraps from source frame 104 to 60 while
    // boot work is still pending, then plays the pulse forward again.
    let frame_number = (elapsed / SOURCE_FRAME_MS) as usize;
    let index = if frame_number < FRAME_COUNT {
        frame_number
    } else {
        FIRST_PULSE_FRAME + (frame_number - FRAME_COUNT) % (FRAME_COUNT - FIRST_PULSE_FRAME)
    };
    let index_offset = index * 4;
    let offset = u32::from_le_bytes(ACTIVITY[index_offset..index_offset + 4].try_into().unwrap()) as usize;
    let bounds = &ACTIVITY[offset..offset + 4];
    let x = usize::from(bounds[0]);
    let y = usize::from(bounds[1]);
    let width = usize::from(bounds[2] - bounds[0]);
    let height = usize::from(bounds[3] - bounds[1]);
    let source = &ACTIVITY[offset + 4..offset + 4 + width * height * 3];
    frame.draw((412 + x, 284 + y, width, height), |index| {
        let pixel = &source[index * 3..][..3];
        [pixel[0], pixel[1], pixel[2]]
    });
    frame.draw((419, 525, 186, 24), |index| [STARTING[index]; 3]);
    frame.draw((431, 720, 162, 15), |index| [COPYRIGHT[index]; 3]);
}

struct Frame<'a> {
    pixels: &'a mut [u32],
    canvas: Canvas,
    region: (usize, usize, usize, usize),
    opacity: u32,
}

impl Frame<'_> {
    fn draw(
        &mut self,
        (x, y, width, height): (usize, usize, usize, usize),
        sample: impl Fn(usize) -> [u8; 3],
    ) {
        let (left, top) = self.canvas.point(x, y);
        let (right, bottom) = self.canvas.point(x + width, y + height);
        let (region_x, region_y, stride, rows) = self.region;
        let fade = |channel| u32::from(channel) * self.opacity / FADE_MS;
        for y in top.max(region_y)..bottom.min(region_y + rows) {
            let source_row = (y - top) * height / (bottom - top) * width;
            for x in left.max(region_x)..right.min(region_x + stride) {
                let index = source_row + (x - left) * width / (right - left);
                let [blue, green, red] = sample(index);
                self.pixels[(y - region_y) * stride + x - region_x] =
                    fade(blue) | (fade(green) << 8) | (fade(red) << 16);
            }
        }
    }
}
