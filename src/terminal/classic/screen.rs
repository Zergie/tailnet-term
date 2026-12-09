use std::io::{self, Write};

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Console::{
        CHAR_INFO, COMMON_LVB_REVERSE_VIDEO, COMMON_LVB_TRAILING_BYTE, COMMON_LVB_UNDERSCORE, CONSOLE_CURSOR_INFO, CONSOLE_SCREEN_BUFFER_INFO,
        COORD, GetConsoleCursorInfo, GetConsoleScreenBufferInfo, GetLargestConsoleWindowSize,
        ReadConsoleOutputW, SMALL_RECT, SetConsoleScreenBufferSize, SetConsoleWindowInfo,
    },
};

use super::checked;

const BUFFER_ROWS: i16 = 4096;
/// Colors plus the reverse video and underline attributes.
const ATTRIBUTES: u16 = 0xff | COMMON_LVB_REVERSE_VIDEO as u16 | COMMON_LVB_UNDERSCORE as u16;

pub fn resize(console: HANDLE, columns: u16, rows: u16) -> io::Result<()> {
    let current = info(console)?;
    let maximum = unsafe { GetLargestConsoleWindowSize(console) };
    if maximum.X <= 0 || maximum.Y <= 0 {
        return Err(io::Error::last_os_error());
    }
    let width = columns.clamp(1, maximum.X.min(240) as u16) as i16;
    let height = rows.clamp(1, maximum.Y.min(120) as u16) as i16;
    let window = current.srWindow;
    // Windows requires the existing window to fit in the new screen buffer.
    if window.Right >= width || window.Bottom >= BUFFER_ROWS {
        set_window(console, window.Right.saturating_sub(window.Left).min(width - 1) + 1,
            (window.Bottom - window.Top + 1).min(height), 0)?;
    }
    checked(unsafe {
        SetConsoleScreenBufferSize(console, COORD { X: width, Y: BUFFER_ROWS })
    })?;
    let cursor_y = current.dwCursorPosition.Y.min(BUFFER_ROWS - 1);
    let top = window.Top.min(BUFFER_ROWS - height).max(cursor_y.saturating_sub(height - 1)).max(0);
    set_window(console, width, height, top)
}

fn set_window(console: HANDLE, width: i16, height: i16, top: i16) -> io::Result<()> {
    let window = SMALL_RECT { Left: 0, Right: width - 1, Top: top, Bottom: top + height - 1 };
    checked(unsafe { SetConsoleWindowInfo(console, 1, &window) })
}

fn info(console: HANDLE) -> io::Result<CONSOLE_SCREEN_BUFFER_INFO> {
    let mut result = CONSOLE_SCREEN_BUFFER_INFO::default();
    checked(unsafe { GetConsoleScreenBufferInfo(console, &mut result) })?;
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Cell(u16, u16);

#[derive(Default)]
pub struct Screen {
    default_background: u16,
    size: (usize, usize),
    top: i16,
    cells: Vec<Cell>,
    cursor: (i16, i16, bool),
    /// Rows of the client terminal, which may exceed the largest console window.
    pub client_rows: usize,
}

impl Screen {
    pub fn new(console: HANDLE) -> io::Result<Self> {
        Ok(Self {
            default_background: (info(console)?.wAttributes >> 4) & 15,
            ..Self::default()
        })
    }

    pub fn render(&mut self, console: HANDLE, writer: &mut impl Write) -> io::Result<bool> {
        let info = info(console)?;
        let mut cursor_info = CONSOLE_CURSOR_INFO::default();
        checked(unsafe { GetConsoleCursorInfo(console, &mut cursor_info) })?;
        let window = info.srWindow;
        let width = (window.Right - window.Left + 1) as usize;
        let height = (window.Bottom - window.Top + 1) as usize;
        let top = window.Top;
        let size = (width, height);
        let reset = self.size != size || top < self.top;
        // Query newly scrolled lines from the underlying buffer as well as the visible window.
        // This preserves lines that appeared and scrolled out between two polls.
        let mut first = if reset { top } else { self.top };
        let Some(mut cells) = read_rows(console, SMALL_RECT { Top: first, ..window })? else {
            return Ok(false);
        };
        // Once the screen buffer is full, the console scrolls its contents up instead of moving
        // the window down: find where the previous window's rows are now.
        if !reset
            && window.Bottom >= info.dwSize.Y - 1
            && let Some((moved, shifted)) = self.find_moved(console, window, first, &cells)?
        {
            first = moved;
            cells = shifted;
        }
        let scrolled = (top - first) as usize;
        let current = &cells[scrolled * width..];
        let cursor = (
            (info.dwCursorPosition.Y - top).clamp(0, height as i16 - 1),
            (info.dwCursorPosition.X - window.Left).clamp(0, width as i16 - 1),
            cursor_info.bVisible != 0,
        );
        if !reset && scrolled == 0 && self.cells == current && self.cursor == cursor {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\x1b[?25l\x1b[?7l");
        if reset {
            bytes.extend_from_slice(b"\x1b[2J");
        }
        // A line feed on the client's bottom row moves row 1 into the client's scrollback.
        let bottom = height.max(self.client_rows);
        for row in cells[..scrolled * width].chunks_exact(width) {
            render_row(&mut bytes, 1, row, self.default_background)?;
            write!(&mut bytes, "\x1b[{bottom};1H\r\n")?;
        }
        for (index, row) in current.chunks_exact(width).enumerate() {
            if reset || scrolled != 0 || self.cells[index * width..(index + 1) * width] != *row {
                render_row(&mut bytes, index + 1, row, self.default_background)?;
            }
        }
        write!(&mut bytes, "\x1b[{};{}H\x1b[?7h", cursor.0 + 1, cursor.1 + 1)?;
        if cursor.2 {
            bytes.extend_from_slice(b"\x1b[?25h");
        }
        writer.write_all(&bytes)?;
        writer.flush()?;
        self.size = size;
        self.top = top;
        self.cursor = cursor;
        self.cells.clear();
        self.cells.extend_from_slice(current);
        Ok(true)
    }

    /// When the rows above the previous cursor are no longer at `origin`, the previous window's
    /// row, searches the buffer above it for them. Returns their new first row and the cells from
    /// there to the bottom of the window.
    fn find_moved(
        &self,
        console: HANDLE,
        window: SMALL_RECT,
        origin: i16,
        from_origin: &[Cell],
    ) -> io::Result<Option<(i16, Vec<Cell>)>> {
        let width = self.size.0;
        // Rows above the cursor are complete; the cursor row may still be written to.
        let previous = &self.cells[..self.cursor.0 as usize * width];
        if previous.is_empty() || from_origin[..previous.len()] == *previous {
            return Ok(None);
        }
        let mut reach = window.Bottom - window.Top + 1;
        loop {
            let first = origin.saturating_sub(reach).max(0);
            let Some(cells) = read_rows(console, SMALL_RECT { Top: first, ..window })? else {
                return Ok(None);
            };
            if let Some(row) = moved_to(&cells, width, first, origin, previous) {
                return Ok(Some((row, cells[(row - first) as usize * width..].to_vec())));
            }
            if first == 0 {
                // Rewritten in place, or scrolled out of the buffer entirely.
                return Ok(None);
            }
            reach = reach.saturating_mul(2);
        }
    }
}

/// The nearest row above `origin` where `previous` starts in `cells`, which hold the rows
/// from `first` on. The smallest move wins, so repeated identical lines are not invented.
fn moved_to(cells: &[Cell], width: usize, first: i16, origin: i16, previous: &[Cell]) -> Option<i16> {
    (first..origin).rev().find(|&row| {
        let start = (row - first) as usize * width;
        cells.get(start..start + previous.len()) == Some(previous)
    })
}

/// Reads the cells of `area`, or `None` when a concurrent resize clipped the read.
fn read_rows(console: HANDLE, area: SMALL_RECT) -> io::Result<Option<Vec<Cell>>> {
    let width = (area.Right - area.Left + 1) as usize;
    let rows = (area.Bottom - area.Top + 1) as usize;
    let mut raw = vec![CHAR_INFO::default(); width * rows];
    let mut read = area;
    checked(unsafe {
        ReadConsoleOutputW(
            console,
            raw.as_mut_ptr(),
            COORD { X: width as i16, Y: rows as i16 },
            COORD { X: 0, Y: 0 },
            &mut read,
        )
    })?;
    if read.Left != area.Left || read.Top != area.Top
        || read.Right != area.Right || read.Bottom != area.Bottom
    {
        return Ok(None);
    }
    Ok(Some(
        raw.iter()
            .map(|cell| Cell(unsafe { cell.Char.UnicodeChar }, cell.Attributes))
            .collect(),
    ))
}

fn render_row(output: &mut Vec<u8>, line: usize, cells: &[Cell], default_background: u16) -> io::Result<()> {
    write!(output, "\x1b[{line};1H\x1b[0m\x1b[2K")?;
    let end = cells
        .iter()
        .rposition(|cell| !matches!(cell.0, 0 | 32) || (cell.1 >> 4) & 15 != default_background)
        .map_or(0, |index| index + 1);
    for run in cells[..end].chunk_by(|left, right| left.1 & ATTRIBUTES == right.1 & ATTRIBUTES) {
        let color = run[0].1;
        let background = (color >> 4) & 15;
        let background = if background == default_background { 49 } else { ansi_color(background, 40) };
        // The leading reset clears reverse video and underline left by the previous run.
        output.extend_from_slice(b"\x1b[0");
        if color & COMMON_LVB_REVERSE_VIDEO as u16 != 0 {
            output.extend_from_slice(b";7");
        }
        if color & COMMON_LVB_UNDERSCORE as u16 != 0 {
            output.extend_from_slice(b";4");
        }
        // Light gray is the console default; leave the client's own foreground in effect.
        let foreground = if color & 15 == 7 { 39 } else { ansi_color(color & 15, 30) };
        write!(output, ";{foreground};{background}m")?;
        let units: Vec<_> = run.iter()
            .filter(|cell| cell.1 & COMMON_LVB_TRAILING_BYTE as u16 == 0)
            .map(|cell| if cell.0 == 0 { 32 } else { cell.0 })
            .collect();
        output.extend_from_slice(String::from_utf16_lossy(&units).as_bytes());
    }
    output.extend_from_slice(b"\x1b[0m");
    Ok(())
}

fn ansi_color(color: u16, base: u16) -> u16 {
    // The Win32 low bits are blue, green, red; ANSI uses red, green, blue.
    base + ((color & 1) << 2) + (color & 2) + ((color & 4) >> 2) + if color & 8 != 0 { 60 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(lines: &[&str]) -> Vec<Cell> {
        lines.iter().flat_map(|line| line.bytes().map(|byte| Cell(byte.into(), 7))).collect()
    }

    #[test]
    fn finds_rows_the_full_buffer_scrolled_up() {
        // Rows 10..15 of a buffer; the previous window started at row 14 and showed "c", "d".
        let cells = rows(&["a", "b", "c", "d", "e", "f"]);
        let previous = rows(&["c", "d"]);
        assert_eq!(moved_to(&cells, 1, 10, 14, &previous), Some(12));
        // Repeated lines: the smallest move is taken.
        let cells = rows(&["x", "x", "x", "x"]);
        assert_eq!(moved_to(&cells, 1, 10, 13, &rows(&["x", "x"])), Some(12));
        // Rewritten in place: no match.
        assert_eq!(moved_to(&cells, 1, 10, 13, &rows(&["y"])), None);
    }

    #[test]
    fn forwards_default_background_without_painting_a_black_rectangle() {
        let mut output = Vec::new();
        render_row(&mut output, 1, &[Cell(b'x' as u16, 7), Cell(32, 0x47), Cell(32, 7)], 0).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(";49m"), "{text:?}");
        assert!(!text.contains(";40m"), "{text:?}");
        assert!(text.contains(";41m "), "{text:?}");
    }

    #[test]
    fn renders_reverse_video_and_underline() {
        let mut output = Vec::new();
        let cells = [Cell(b'a'.into(), 7), Cell(b'b'.into(), 7 | 0x4000), Cell(b'c'.into(), 7 | 0x8000)];
        render_row(&mut output, 1, &cells, 0).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("\x1b[0;39;49ma"), "{text:?}");
        assert!(text.contains("\x1b[0;7;39;49mb"), "{text:?}");
        assert!(text.contains("\x1b[0;4;39;49mc"), "{text:?}");
    }

    #[test]
    fn forwards_default_foreground_as_default_and_keeps_explicit_colors() {
        let mut output = Vec::new();
        render_row(&mut output, 1, &[Cell(b'x'.into(), 7), Cell(b'y'.into(), 0xC)], 0).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(";39;49mx"), "{text:?}");
        assert!(!text.contains(";37;"), "{text:?}");
        assert!(text.contains(";91;49my"), "{text:?}");
    }
}
