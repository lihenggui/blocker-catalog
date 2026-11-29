#!/usr/bin/env python3
"""Normalize SVG logomarks for the catalog and validate their final form."""

import argparse
import math
import re
from pathlib import Path
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import DefusedXMLParser
from defusedxml.common import DefusedXmlException

SVG = "http://www.w3.org/2000/svg"
XLINK_HREF = "{http://www.w3.org/1999/xlink}href"
MAX_BYTES = 32 * 1024

ET.register_namespace("", SVG)
ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")

ELEMENTS = set("""
    svg g defs title desc symbol use path rect circle ellipse line polyline polygon
    linearGradient radialGradient stop clipPath mask
""".split())
PRESENTATION = set("""
    fill fill-opacity fill-rule stroke stroke-width stroke-opacity stroke-linecap
    stroke-linejoin stroke-miterlimit stroke-dasharray stroke-dashoffset clip-path
    clip-rule mask opacity stop-color stop-opacity color display visibility
    shape-rendering paint-order vector-effect
""".split())
ATTRIBUTES = PRESENTATION | set("""
    id viewBox version preserveAspectRatio transform d points x y width height rx ry
    cx cy r fx fy fr x1 y1 x2 y2 offset gradientUnits gradientTransform spreadMethod
    clipPathUnits maskUnits maskContentUnits href
""".split()) | {XLINK_HREF}
IGNORED_STYLE = {"enable-background", "image-rendering", "text-rendering"}
FRAGMENT = r"#[a-zA-Z0-9_.:-]+"
LOCAL_URL = re.compile(r"""url\(\s*(['"]?)(""" + FRAGMENT + r""")\1\s*\)""", re.I)
NUMBER = r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
SURFACES = ("#FFFBFE", "#1C1B1F")


class SvgError(ValueError):
    """An SVG cannot safely be used as a catalog icon."""


class SvgTree(ET.TreeBuilder):
    def pi(self, target, text):
        raise SvgError(f"processing instruction {target!r} is not allowed")


def parse_svg(data):
    try:
        parser = DefusedXMLParser(target=SvgTree(), forbid_dtd=True)
        parser.feed(data)
        root = parser.close()
    except (ET.ParseError, DefusedXmlException) as exc:
        raise SvgError(f"invalid SVG XML: {exc}") from exc
    if root.tag not in (f"{{{SVG}}}svg", "svg"):
        raise SvgError("expected an SVG root element")
    return root


def pixel_length(value):
    if match := re.fullmatch(rf"({NUMBER})(?:px)?", value.strip()):
        length = float(match[1])
        if math.isfinite(length) and length > 0:
            return length
    raise SvgError(f"expected a positive pixel dimension, got {value!r}")


def view_box(root):
    if "viewBox" not in root.attrib:
        raise SvgError("missing viewBox")
    tokens = re.split(r"\s*,\s*|\s+", root.attrib["viewBox"].strip())
    if len(tokens) != 4 or not all(re.fullmatch(NUMBER, token) for token in tokens):
        raise SvgError("viewBox must contain four numbers")
    x, y, width, height = map(float, tokens)
    if not all(map(math.isfinite, (x, y, width, height))) or width <= 0 or height <= 0:
        raise SvgError("viewBox must be finite with positive dimensions")
    return x, y, width, height


def validate_svg(data):
    if len(data) > MAX_BYTES:
        raise SvgError("SVG exceeds 32 KiB")
    root = parse_svg(data)
    _, _, width, height = view_box(root)
    if width != height:
        raise SvgError("viewBox must be square")
    for key in ("width", "height"):
        if key in root.attrib and pixel_length(root.attrib[key]) > width:
            raise SvgError(f"{key} exceeds the viewBox")

    for element in root.iter():
        name = element.tag.removeprefix(f"{{{SVG}}}")
        if name not in ELEMENTS:
            raise SvgError(f"element {element.tag!r} is not allowed")
        if name == "svg" and element is not root:
            raise SvgError("nested SVG elements are not allowed")
        for key, value in element.attrib.items():
            if key not in ATTRIBUTES:
                raise SvgError(f"attribute {key!r} is not allowed")
            if key in ("href", XLINK_HREF) and not re.fullmatch(FRAGMENT, value):
                raise SvgError(f"external reference {value!r} is not allowed")
            if re.search(r"url\s*\(|\\", LOCAL_URL.sub("", value), re.I):
                raise SvgError(f"only local url(#fragment) references are allowed in {key!r}")


def declarations(style):
    result = {}
    for item in style.split(";"):
        if not item.strip():
            continue
        key, _, value = item.partition(":")
        key, value = key.strip(), value.strip()
        if key in IGNORED_STYLE:
            continue
        if key not in PRESENTATION or not value or "!" in value:
            raise SvgError(f"unsupported style declaration {item.strip()!r}")
        result[key] = value
    return result


def inline_styles(root):
    rules = []
    for element in root.iter():
        if element.tag not in (f"{{{SVG}}}style", "style"):
            continue
        css = re.sub(r"/\*.*?\*/", "", element.text or "", flags=re.S)
        blocks = re.findall(r"([^{}]+)\{([^{}]*)\}", css)
        if re.sub(r"[^{}]+\{[^{}]*\}", "", css).strip():
            raise SvgError("unsupported CSS block")
        for selector, style in blocks:
            classes = [part.strip() for part in selector.split(",")]
            if not all(re.fullmatch(r"\.[\w-]+", name) for name in classes):
                raise SvgError(f"unsupported CSS selector {selector.strip()!r}")
            rules.append(({name[1:] for name in classes}, declarations(style)))

    for element in root.iter():
        classes = element.attrib.pop("class", "").split()
        for selectors, style in rules:
            if selectors.intersection(classes):
                element.attrib.update(style)
        element.attrib.update(declarations(element.attrib.pop("style", "")))


def remove_metadata(root):
    for element in root.iter():
        for child in list(element):
            name = child.tag.removeprefix(f"{{{SVG}}}")
            if name in {"metadata", "style"} or child.tag.startswith("{") and not child.tag.startswith(f"{{{SVG}}}"):
                element.remove(child)
        for key in list(element.attrib):
            if (key.startswith("{") and key != XLINK_HREF
                    or key.startswith(("data-", "aria-"))
                    or key in {"alt", "enable-background", "role"}):
                del element.attrib[key]


def contrast(first, second):
    def luminance(color):
        channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
        linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
                  for value in channels]
        return sum(weight * value for weight, value in zip((0.2126, 0.7152, 0.0722), linear))

    dark, light = sorted(map(luminance, (first, second)))
    return (light + 0.05) / (dark + 0.05)


def format_number(value):
    return format(value, ".15g")


def apply_brand_color(root, color, box, *, contrast_tile):
    if not re.fullmatch(r"#[a-fA-F0-9]{6}", color):
        raise SvgError("brand color must be a six-digit hex code")
    marks = [child for child in root if child.tag not in (f"{{{SVG}}}title", f"{{{SVG}}}desc")]
    if len(marks) != 1 or marks[0].tag != f"{{{SVG}}}path":
        raise SvgError("--brand-color requires a single path")
    mark = marks[0]
    mark.set("fill", color.upper())
    if not contrast_tile and min(contrast(color, surface) for surface in SURFACES) >= 3:
        return

    x, y, side, _ = box
    root.remove(mark)
    ET.SubElement(root, f"{{{SVG}}}rect", {
        "x": format_number(x), "y": format_number(y), "width": format_number(side),
        "height": format_number(side), "rx": format_number(side * 0.2), "fill": color.upper(),
    })
    offset_x = format_number(0.3 * (x + side / 2))
    offset_y = format_number(0.3 * (y + side / 2))
    group = ET.SubElement(root, f"{{{SVG}}}g", {"transform": f"translate({offset_x} {offset_y}) scale(0.7)"})
    mark.set("fill", "#FFFFFF")
    group.append(mark)


def normalize_svg(data, *, brand_color=None, contrast_tile=False):
    if contrast_tile and brand_color is None:
        raise SvgError("--contrast-tile requires --brand-color")
    root = parse_svg(data)
    if "viewBox" not in root.attrib:
        width, height = (pixel_length(root.get(key, "")) for key in ("width", "height"))
        root.set("viewBox", f"0 0 {format_number(width)} {format_number(height)}")
    for key in ("width", "height", "x", "y"):
        root.attrib.pop(key, None)

    inline_styles(root)
    remove_metadata(root)
    for element in root.iter():
        if not element.tag.startswith("{"):
            element.tag = f"{{{SVG}}}{element.tag}"

    x, y, width, height = view_box(root)
    side = max(width, height)
    box = x - (side - width) / 2, y - (side - height) / 2, side, side
    root.set("viewBox", " ".join(map(format_number, box)))
    if brand_color is not None:
        apply_brand_color(root, brand_color, box, contrast_tile=contrast_tile)

    for element in root.iter():
        attributes = sorted(element.attrib.items())
        element.attrib.clear()
        element.attrib.update(attributes)
        if element.text and not element.text.strip():
            element.text = None
        element.tail = None
    ET.indent(root, space="  ")
    result = ET.tostring(root, encoding="utf-8") + b"\n"
    validate_svg(result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--brand-color", help="six-digit brand hex for a single-path SVG")
    parser.add_argument("--contrast-tile", action="store_true",
                        help="always use a contrast tile with --brand-color")
    args = parser.parse_args()
    try:
        args.output.write_bytes(normalize_svg(args.source.read_bytes(), brand_color=args.brand_color,
                                              contrast_tile=args.contrast_tile))
    except (OSError, SvgError) as exc:
        parser.exit(1, f"ERROR: {args.source}: {exc}\n")


if __name__ == "__main__":
    main()
