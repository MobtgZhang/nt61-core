#!/usr/bin/env python3
"""Drive SHELL_BROWSE_EDIT_INPUT probes with real keyboard and pointer input."""
import importlib.util
import pathlib
import time


def pixels(path, bounds):
    left, top, right, bottom = bounds
    with path.open("rb") as stream:
        assert stream.readline() == b"P6\n"
        width, height = map(int, stream.readline().split())
        assert stream.readline() == b"255\n"
        assert 0 <= left < right <= width and 0 <= top < bottom <= height
        data = stream.read()
    return b"".join(data[(row * width + left) * 3:(row * width + right) * 3]
                    for row in range(top, bottom))


def interact(qmp, output, index, click):
    def key(value):
        qmp.call("human-monitor-command", **{"command-line": f"sendkey {value} 60"})
        time.sleep(0.18)

    def screenshot(stage):
        path = output / f"probe{index}-{stage}.ppm"
        qmp.call("screendump", filename=str(path))
        return path

    def point(path, x, y):
        with path.open("rb") as stream:
            stream.readline()
            width, height = map(int, stream.readline().split())
        qmp.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": axis, "value": value * 32767 // (extent - 1)}}
            for axis, value, extent in (("x", x, width), ("y", y, height))
        ])

    def wheel(direction):
        qmp.call("input-send-event", events=[
            {"type": "btn", "data": {"button": direction, "down": down}}
            for down in (True, False)
        ])
        time.sleep(0.3)

    def hold(down):
        qmp.call("input-send-event", events=[
            {"type": "btn", "data": {"button": "left", "down": down}}
        ])
        time.sleep(0.2)

    time.sleep(2)
    initial = screenshot("initial")
    point(initial, 773, 626)
    time.sleep(0.2)
    initial = screenshot("initial")
    hold(True)
    point(initial, 837, 682)
    time.sleep(0.2)
    hold(False)
    resized = screenshot("resized")
    outside_original = (800, 650, 825, 666)
    original_footer = (260, 555, 735, 620)
    assert pixels(initial, outside_original) != pixels(resized, outside_original), "Resize grip did not grow the dialog"
    assert pixels(initial, original_footer) != pixels(resized, original_footer), "Controls did not move during resize"
    hold(True)
    point(resized, 773, 626)
    time.sleep(0.2)
    hold(False)
    assert pixels(initial, original_footer) == pixels(screenshot("resize-restored"), original_footer), "Controls did not return to the original layout"
    click(329, 473)
    time.sleep(0.5)
    expanded = screenshot("expanded")
    tree_content = (350, 227, 718, 535)
    assert pixels(initial, tree_content) != pixels(expanded, tree_content), "Tree did not expand"
    point(expanded, 730, 300)
    wheel("wheel-down")
    scrolled = screenshot("scrolled")
    assert pixels(expanded, tree_content) != pixels(scrolled, tree_content), "Tree did not scroll"
    wheel("wheel-up")
    click(747, 533)
    arrow = screenshot("scroll-arrow")
    assert pixels(expanded, tree_content) != pixels(arrow, tree_content), "Scroll arrow did not move the tree"
    click(747, 230)
    assert pixels(expanded, tree_content) == pixels(screenshot("scroll-arrow-back"), tree_content), "Up arrow did not restore the original position"
    click(747, 510)
    page = screenshot("scroll-page")
    assert pixels(arrow, tree_content) != pixels(page, tree_content), "Scrollbar track did not page down"
    click(747, 260)
    assert pixels(expanded, tree_content) == pixels(screenshot("scroll-page-back"), tree_content), "Scrollbar track did not page back up"
    point(expanded, 747, 259)
    hold(True)
    point(expanded, 747, 520)
    time.sleep(0.2)
    dragged = screenshot("scroll-dragged")
    assert pixels(expanded, tree_content) != pixels(dragged, tree_content), "Scrollbar thumb did not drag"
    point(expanded, 747, 259)
    time.sleep(0.2)
    hold(False)
    restored = screenshot("scroll-restored")
    assert pixels(expanded, tree_content) == pixels(restored, tree_content), "Scrollbar did not return to its original position"
    key("tab")
    key("end")
    for character in ("backslash", "q", "q"):
        key(character)
    key("ret")
    time.sleep(0.3)
    status_line = (266, 199, 735, 219)
    invalid = screenshot("invalid-path")
    assert pixels(expanded, status_line) != pixels(invalid, status_line), "No invalid path feedback"
    key("backspace")
    key("backspace")
    for character in "fonts":
        key(character)
    screenshot("typed-path")
    if index == 0:
        key("ret")
    else:
        click(628, 602)
    time.sleep(2)
    screenshot("no-new-folder")
    key("shift-tab")
    key("esc")
    time.sleep(2)
    screenshot("before-create")
    click(317, 602)
    time.sleep(0.5)
    screenshot("created-folder")
    key("esc")
    time.sleep(2)
    before_denied = screenshot("before-denied-create")
    click(317, 602)
    denied = screenshot("denied-create")
    assert pixels(before_denied, status_line) != pixels(denied, status_line), "No access denial feedback"
    key("esc")


if __name__ == "__main__":
    runner_path = pathlib.Path(__file__).with_name("test-windows-installers.py")
    spec = importlib.util.spec_from_file_location("installer_runner", runner_path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    raise SystemExit(runner.main(probe_interaction=interact))
