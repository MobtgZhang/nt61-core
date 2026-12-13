//! Produce Windows XPS 1.0 fixed documents in an OPC package.
use super::{page_order, paper, selected_text, AppState, ApplicationSession, PrintDialog};
use crate::applications::{photo_viewer::codec, rich_text::package};
use crate::graphics::Surface;
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;

const XPS_NS: &str = "http://schemas.microsoft.com/xps/2005/06";
const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const LIMIT: usize = nt61_abi::desktop_bridge::MAX_TRANSFER;
const MAX_PAGES: usize = 1024;
const XPS_UNITS_PER_POINT: f32 = 96.0 / 72.0;
const CONTENT_TYPES: &str = concat!(
    r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">"#,
    r#"<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>"#,
    r#"<Default Extension="fdseq" ContentType="application/vnd.ms-package.xps-fixeddocumentsequence+xml"/>"#,
    r#"<Default Extension="fdoc" ContentType="application/vnd.ms-package.xps-fixeddocument+xml"/>"#,
    r#"<Default Extension="fpage" ContentType="application/vnd.ms-package.xps-fixedpage+xml"/>"#,
    r#"<Default Extension="ttf" ContentType="application/vnd.ms-opentype"/>"#,
    r#"<Default Extension="png" ContentType="image/png"/>"#,
    "</Types>"
);

fn relationships(kind: &str, target: &str) -> Vec<u8> {
    format!(
        r#"<Relationships xmlns="{REL_NS}"><Relationship Id="R1" Type="{XPS_NS}/{kind}" Target="{target}"/></Relationships>"#
    )
    .into_bytes()
}

fn text_attribute(output: &mut String, text: &str) {
    // XAML treats a leading brace as a markup extension, even after XML decoding.
    if text.starts_with('{') {
        output.push_str("{}");
    }
    for character in text.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\u{0}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => output.push('\u{fffd}'),
            _ => output.push(character),
        }
    }
}

fn text_pages(
    app: &ApplicationSession,
    options: &PrintDialog,
    margins: [f32; 4],
    available: (f32, f32),
) -> Result<Vec<String>, String> {
    let text = selected_text(app, options)?;
    let font = app.notepad.font;
    let size = font.points.clamp(1, 144) as f32 * XPS_UNITS_PER_POINT;
    let line_height = size * 1.2;
    let lines = (available.1 / line_height) as usize;
    if lines == 0 || available.0 < size {
        return Err("Margins leave no printable area.".into());
    }
    let face = nt61_fonts::FontFace::from_bytes(font.bytes()).map_err(String::from)?;
    let metric_size = (size * 16.0) as u32;
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let mut row = String::new();
        let mut width = 0.0;
        let expanded = line.trim_end_matches('\r').replace('\t', "    ");
        for character in expanded.chars() {
            let advance = face
                .metrics(character, metric_size)
                .map_or(size * 0.6, |metrics| metrics.advance_width / 16.0);
            if width + advance > available.0 && !row.is_empty() {
                rows.push(core::mem::take(&mut row));
                width = 0.0;
            }
            row.push(character);
            width += advance;
        }
        rows.push(row);
    }
    let pages = rows
        .chunks(lines)
        .map(|rows| {
            let mut xml = String::new();
            for (index, row) in rows.iter().enumerate() {
                if row.is_empty() {
                    continue;
                }
                let x = margins[0];
                let y = margins[2] + size + index as f32 * line_height;
                let _ = write!(
                    xml,
                    r##"<Glyphs FontUri="/Resources/Document.ttf" FontRenderingEmSize="{size:.3}" OriginX="{x:.3}" OriginY="{y:.3}" Fill="#FF000000" UnicodeString=""##
                );
                text_attribute(&mut xml, row);
                xml.push_str("\"/>");
            }
            xml
        })
        .collect();
    Ok(pages)
}

fn image_page(
    source: &Surface,
    margins: [f32; 4],
    available: (f32, f32),
) -> Result<(String, Vec<u8>), String> {
    let (source_width, source_height) = (source.width(), source.height());
    if source_width == 0 || source_height == 0 {
        return Err("No picture is loaded.".into());
    }
    let scale = (available.0 / source_width as f32).min(available.1 / source_height as f32);
    let width = source_width as f32 * scale;
    let height = source_height as f32 * scale;
    let left = margins[0] + (available.0 - width) / 2.0;
    let top = margins[2] + (available.1 - height) / 2.0;
    let right = left + width;
    let bottom = top + height;

    let longest = source_width.max(source_height).max(800);
    let raster_width = (u64::from(source_width) * 800 / u64::from(longest)).max(1) as u32;
    let raster_height = (u64::from(source_height) * 800 / u64::from(longest)).max(1) as u32;
    let mut raster = Surface::new(raster_width, raster_height);
    for y in 0..raster_height {
        for x in 0..raster_width {
            let sx = (u64::from(x) * u64::from(source_width) / u64::from(raster_width)) as u32;
            let sy = (u64::from(y) * u64::from(source_height) / u64::from(raster_height)) as u32;
            raster.set_pixel(x, y, source.pixel(sx, sy).unwrap_or(0));
        }
    }
    let png = codec::encode("print.png", &raster).map_err(String::from)?;
    let page = format!(
        concat!(
            r#"<Path Data="M {left:.3},{top:.3} L {right:.3},{top:.3} {right:.3},{bottom:.3} {left:.3},{bottom:.3} Z">"#,
            r#"<Path.Fill><ImageBrush ImageSource="/Resources/Document.png" "#,
            r#"Viewbox="0,0,{raster_width},{raster_height}" ViewboxUnits="Absolute" "#,
            r#"Viewport="{left:.3},{top:.3},{width:.3},{height:.3}" ViewportUnits="Absolute"/></Path.Fill></Path>"#
        ),
        left = left,
        top = top,
        right = right,
        bottom = bottom,
        raster_width = raster_width,
        raster_height = raster_height,
        width = width,
        height = height,
    );
    Ok((page, png))
}

pub(in crate::applications) fn document(
    app: &ApplicationSession,
    options: &PrintDialog,
) -> Result<Vec<u8>, String> {
    if !options.valid_options() {
        return Err("Invalid print options.".into());
    }
    let (width, height, margins) = paper(app);
    let width = width * XPS_UNITS_PER_POINT;
    let height = height * XPS_UNITS_PER_POINT;
    let margins = margins.map(|value| value * XPS_UNITS_PER_POINT);
    let available = (
        width - margins[0] - margins[1],
        height - margins[2] - margins[3],
    );
    if !(available.0 > 0.0 && available.1 > 0.0) {
        return Err("Margins leave no printable area.".into());
    }
    let (pages, resource, data) = match &app.state {
        AppState::Document(_) => (
            text_pages(app, options, margins, available)?,
            "Resources/Document.ttf",
            app.notepad.font.bytes().to_vec(),
        ),
        AppState::Paint(paint) => {
            let (page, data) = image_page(&paint.canvas, margins, available)?;
            (vec![page], "Resources/Document.png", data)
        }
        _ => return Err("This application has no XPS print output.".into()),
    };
    let order = page_order(pages.len(), options)?;
    if order.len() > MAX_PAGES {
        return Err("The XPS job exceeds 1024 pages.".into());
    }
    let mut size = data.len();
    let mut parts = vec![
        (String::from("[Content_Types].xml"), CONTENT_TYPES.as_bytes().to_vec()),
        (String::from("_rels/.rels"), relationships("fixedrepresentation", "/FixedDocumentSequence.fdseq")),
        (
            String::from("FixedDocumentSequence.fdseq"),
            format!(r#"<FixedDocumentSequence xmlns="{XPS_NS}"><DocumentReference Source="/Documents/1/Document.fdoc"/></FixedDocumentSequence>"#).into_bytes(),
        ),
        (String::from(resource), data),
    ];
    let resource_uri = format!("/{resource}");
    let mut fixed_document = format!(r#"<FixedDocument xmlns="{XPS_NS}">"#);
    for (number, index) in order.enumerate() {
        let number = number + 1;
        let page = &pages[index];
        size += page.len() + 1024;
        if size > LIMIT {
            return Err("The XPS print file exceeds 4 MiB.".into());
        }
        let _ = write!(
            fixed_document,
            r#"<PageContent Source="Pages/{number}.fpage"/>"#
        );
        parts.push((
            format!("Documents/1/Pages/{number}.fpage"),
            format!(r#"<FixedPage xmlns="{XPS_NS}" xml:lang="en-US" Width="{width:.3}" Height="{height:.3}">{page}</FixedPage>"#).into_bytes(),
        ));
        parts.push((
            format!("Documents/1/Pages/_rels/{number}.fpage.rels"),
            relationships("required-resource", &resource_uri),
        ));
    }
    fixed_document.push_str("</FixedDocument>");
    parts.push((
        String::from("Documents/1/Document.fdoc"),
        fixed_document.into_bytes(),
    ));
    let output = package::write(&parts);
    if output.len() > LIMIT {
        return Err("The XPS print file exceeds 4 MiB.".into());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::applications::{common_dialogs, AppId};

    fn options(app: &mut ApplicationSession) -> PrintDialog {
        common_dialogs::open_print(app);
        let Some(common_dialogs::Dialog::Print(options)) = app.common_dialog.take() else {
            panic!("missing print settings");
        };
        options
    }

    #[test]
    fn applies_xps_range_copies_and_orientation() {
        let mut app = ApplicationSession::new(1, AppId::Notepad, 0);
        app.notepad.font.points = 144;
        app.notepad.page.letter = true;
        app.notepad.page.landscape = true;
        app.paste("One\nTwo\nThree\nFour\n{5}&");
        let mut options = options(&mut app);
        options.range = true;
        options.from = "3".into();
        options.to = "3".into();
        options.copies = "2".into();
        let xps = document(&app, &options).unwrap();
        for number in 1..=2 {
            let path = format!("Documents/1/Pages/{number}.fpage");
            let page = package::part(&xps, &path).unwrap();
            let page = roxmltree::Document::parse(core::str::from_utf8(&page).unwrap()).unwrap();
            let fixed = page.root_element();
            assert_eq!(fixed.attribute("Width"), Some("1056.000"));
            assert_eq!(fixed.attribute("Height"), Some("816.000"));
            assert_eq!(
                fixed
                    .first_element_child()
                    .unwrap()
                    .attribute("UnicodeString"),
                Some("{}{5}&")
            );
        }
        assert!(package::part(&xps, "Documents/1/Pages/3.fpage").is_err());
        options.from = "4".into();
        options.to = "4".into();
        assert!(document(&app, &options).is_err());
    }

    #[test]
    fn paint_xps_has_a_png_resource_with_the_original_pixels() {
        let mut app = ApplicationSession::new(1, AppId::Paint, 0);
        let AppState::Paint(paint) = &mut app.state else {
            panic!("missing paint canvas");
        };
        paint.canvas = Surface::new(2, 1);
        paint.canvas.set_pixel(1, 0, 0xffff0000);
        let options = options(&mut app);
        let xps = document(&app, &options).unwrap();
        let png = package::part(&xps, "Resources/Document.png").unwrap();
        let (image, _) = codec::decode(&png, 0).unwrap();
        assert_eq!((image.width(), image.height()), (2, 1));
        assert_eq!(image.pixel(1, 0), Some(0xffff0000));
        let relations = package::part(&xps, "Documents/1/Pages/_rels/1.fpage.rels").unwrap();
        let relations = core::str::from_utf8(&relations).unwrap();
        assert!(relations.contains("Target=\"/Resources/Document.png\""));
    }
}
