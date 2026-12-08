#!/usr/bin/env python3
# /// script
# requires-python = ">=3.13"
# dependencies = [
#     "pillow>=13.0.0",
#     "pillow-heif>=1.0.0",
# ]
# ///
"""
Clean up images and videos before sharing them.

Every file in target/ is scanned with ClamAV, converted to the chosen format,
downscaled if it is too large and stripped of all metadata.

    python3 process.py jpg    Images to JPEG
    python3 process.py png    Images to PNG
    python3 process.py mp4    Videos and animated images to MP4

Results go to result/<format>/, originals to result/old/,
infected files to result/quarantine/.
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path

from PIL import Image, ImageCms, ImageOps, ImageSequence

try:
    from pillow_heif import register_heif_opener

    register_heif_opener()
    HEIF_SUPPORTED = True
except ImportError:
    HEIF_SUPPORTED = False


# Folders, relative to this script
BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = Path("target")
RESULT_DIR = Path("result")
OLD_DIR = RESULT_DIR / "old"
QUARANTINE_DIR = RESULT_DIR / "quarantine"

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".heif", ".avif"}
VIDEO_EXTENSIONS = {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v"}
HEIF_EXTENSIONS = {".heic", ".heif"}

# Formats that can hold an animation
ANIMATED_FORMATS = {"GIF", "WEBP", "PNG"}

# Modes PNG can store as-is
PNG_MODES = {"1", "L", "LA", "I", "I;16", "P", "RGB", "RGBA"}

DEFAULT_MAX_SIZE = (2560, 1600)
DEFAULT_JPEG_QUALITY = 95
JPEG_BACKGROUND = (255, 255, 255)

# Warn when the virus database is older than this
DATABASE_MAX_AGE_DAYS = 7

EXIF_ORIENTATION = 0x0112

# ClamAV verdicts that mean the file is safe to open
CLEAN_VERDICTS = {"OK", "Empty file"}

# Order of actions in the summary
ACTIONS = ["converted", "resized", "stripped", "remuxed", "skipped", "failed"]


@dataclass
class Result:
    source: Path
    action: str = "failed"
    output: Path | None = None
    size_before: int = 0
    size_after: int = 0
    note: str = ""


# ---------------------------------------------------------------- Helpers


def fits(size, max_size):
    return size[0] <= max_size[0] and size[1] <= max_size[1]


def is_animated(img):
    return img.format in ANIMATED_FORMATS and getattr(img, "is_animated", False)


def is_animated_file(path):
    try:
        with Image.open(path) as img:
            return is_animated(img)
    except Exception:
        return False


def human_size(size):
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def partial_path(path):
    # Write here first, so a crash never leaves a broken file in the results
    return path.with_name(f".{path.stem}.partial{path.suffix}")


def unique_output_path(source, folder, extension, taken):
    relative = source.relative_to(TARGET_DIR).with_suffix(extension)
    path = folder / relative
    counter = 1
    while path.exists() or path in taken:
        path = folder / relative.with_name(f"{relative.stem}_{counter}{extension}")
        counter += 1
    taken.add(path)
    return path


# ---------------------------------------------------------------- Images


def convert_to_srgb(img):
    """Bake the color profile into sRGB, so the profile itself can be dropped.

    Colors stay correct, and the profile can't reveal the camera or the device.
    """
    profile = img.info.pop("icc_profile", None)
    if not profile or img.mode not in ("RGB", "RGBA", "CMYK"):
        return img

    try:
        img = ImageCms.profileToProfile(
            img,
            ImageCms.ImageCmsProfile(io.BytesIO(profile)),
            ImageCms.createProfile("sRGB"),
            outputMode="RGBA" if img.mode == "RGBA" else "RGB",
        )
    except ImageCms.PyCMSError:
        pass

    # Pillow attaches the new sRGB profile, but untagged images are sRGB anyway
    img.info.pop("icc_profile", None)
    return img


def flatten_to_rgb(img):
    """JPEG has no transparency, so put transparent images on a solid background."""
    has_alpha = img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info
    if not has_alpha:
        return img.convert("RGB")

    rgba = img.convert("RGBA")
    flat = Image.new("RGB", rgba.size, JPEG_BACKGROUND)
    flat.paste(rgba, mask=rgba.getchannel("A"))
    return flat


def can_strip_losslessly(img, max_size):
    """A JPEG that needs no changes except metadata removal is not re-encoded."""
    return (
        img.format == "JPEG"
        and img.mode in ("RGB", "L")
        and fits(img.size, max_size)
        and img.getexif().get(EXIF_ORIENTATION, 1) == 1
        and "icc_profile" not in img.info
    )


def strip_jpeg_metadata(data):
    """Remove metadata segments from JPEG bytes without touching the image data.

    Drops EXIF, XMP, ICC, IPTC, comments and anything after the end of the image
    (some phones hide extra data there). Keeps only what's needed to decode it.
    """
    COMMENT, APP0, APP14, APP15 = 0xFE, 0xE0, 0xEE, 0xEF
    START_OF_SCAN, END_OF_IMAGE = 0xDA, 0xD9

    def keep(marker, payload):
        if marker == COMMENT:
            return False
        if APP0 <= marker <= APP15:
            # Adobe segment only holds the color transform flag
            return marker == APP14 and payload.startswith(b"Adobe")
        return True

    if not data.startswith(b"\xff\xd8"):
        raise ValueError("Not a JPEG")

    out = bytearray(b"\xff\xd8")
    pos = 2
    while True:
        if data[pos] != 0xFF:
            raise ValueError("Broken JPEG")
        marker = data[pos + 1]

        if marker == 0xFF:  # Padding
            pos += 1
            continue
        if marker == END_OF_IMAGE:
            out += b"\xff\xd9"
            return bytes(out)

        length = int.from_bytes(data[pos + 2 : pos + 4], "big")
        segment = data[pos : pos + 2 + length]
        pos += 2 + length
        if keep(marker, segment[4:]):
            out += segment

        if marker == START_OF_SCAN:
            # Compressed data runs until the next real marker
            start = pos
            while True:
                pos = data.index(b"\xff", pos)
                following = data[pos + 1]
                if following == 0x00 or 0xD0 <= following <= 0xD7:
                    pos += 2
                else:
                    break
            out += data[start:pos]


def process_image(source, output, fmt, max_size, quality, dry_run):
    result = Result(source, output=output, size_before=source.stat().st_size)
    temp = partial_path(output)

    try:
        if source.suffix.lower() in HEIF_EXTENSIONS and not HEIF_SUPPORTED:
            raise RuntimeError("HEIC needs pillow-heif")

        with Image.open(source) as original:
            if is_animated(original):
                result.action = "skipped"
                result.note = "animated, use mp4"
                return result

            if fmt == "jpg" and can_strip_losslessly(original, max_size):
                try:
                    data = strip_jpeg_metadata(source.read_bytes())
                    Image.open(io.BytesIO(data)).load()
                except (ValueError, IndexError, OSError):
                    pass  # Fall back to re-encoding
                else:
                    result.action = "stripped"
                    if not dry_run:
                        output.parent.mkdir(parents=True, exist_ok=True)
                        temp.write_bytes(data)
                        temp.replace(output)
                        result.size_after = output.stat().st_size
                    return result

            img = ImageOps.exif_transpose(original)

        if fits(img.size, max_size):
            result.action = "converted"
        else:
            result.action = "resized"
            img.thumbnail(max_size, Image.Resampling.LANCZOS)

        img = convert_to_srgb(img)

        if dry_run:
            return result

        output.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "jpg":
            img = flatten_to_rgb(img)
            img.save(temp, "JPEG", quality=quality, optimize=True, progressive=True)
        else:
            if img.mode not in PNG_MODES:
                img = img.convert("RGBA" if "A" in img.getbands() else "RGB")
            img.save(temp, "PNG", optimize=True)

        temp.replace(output)
        result.size_after = output.stat().st_size

    except Exception as error:
        temp.unlink(missing_ok=True)
        result.action = "failed"
        result.note = str(error)

    return result


# ---------------------------------------------------------------- Videos


def probe_streams(source):
    command = ["ffprobe", "-v", "error", "-print_format", "json", "-show_streams", str(source)]
    probe = subprocess.run(command, capture_output=True, text=True)
    if probe.returncode != 0:
        raise RuntimeError(probe.stderr.strip() or "ffprobe failed")
    return json.loads(probe.stdout)["streams"]


def displayed_size(stream):
    """Phones store portrait videos as landscape plus a rotation flag."""
    width, height = stream["width"], stream["height"]
    rotation = 0
    for side_data in stream.get("side_data_list", []):
        rotation = int(side_data.get("rotation", rotation))
    if abs(rotation) % 180 == 90:
        return height, width
    return width, height


def fit_video(size, max_size):
    scale = min(1, max_size[0] / size[0], max_size[1] / size[1])
    # H.264 in yuv420p needs even dimensions
    return int(size[0] * scale) // 2 * 2, int(size[1] * scale) // 2 * 2


def animation_to_apng(source, folder):
    """FFmpeg can't read animated WEBP, so Pillow unpacks the frames into an APNG first."""
    frames, durations = [], []
    with Image.open(source) as img:
        for frame in ImageSequence.Iterator(img):
            frame.load()
            durations.append(frame.info.get("duration") or 100)
            frames.append(flatten_to_rgb(frame))

    path = folder / "animation.apng"
    frames[0].save(path, "PNG", save_all=True, append_images=frames[1:], duration=durations, loop=0)
    return path


def process_video(source, output, max_size, dry_run):
    result = Result(source, output=output, size_before=source.stat().st_size)
    temp = partial_path(output)
    scratch = tempfile.TemporaryDirectory(dir=RESULT_DIR)

    try:
        if source.suffix.lower() in IMAGE_EXTENSIONS:
            source = animation_to_apng(source, Path(scratch.name))

        streams = probe_streams(source)
        video = next(
            (s for s in streams if s["codec_type"] == "video" and not s.get("disposition", {}).get("attached_pic")),
            None,
        )
        audio = next((s for s in streams if s["codec_type"] == "audio"), None)
        if video is None:
            raise RuntimeError("No video stream")

        size = displayed_size(video)
        new_size = fit_video(size, max_size)

        # Streams that already play everywhere are copied as-is: fast and lossless
        copy_video = video["codec_name"] == "h264" and video.get("pix_fmt") == "yuv420p" and new_size == size
        copy_audio = audio is None or audio["codec_name"] == "aac"

        if copy_video and copy_audio:
            result.action = "remuxed"
        elif fits(size, max_size):
            result.action = "converted"
        else:
            result.action = "resized"

        if dry_run:
            return result

        # Only the first video and audio stream, so subtitles, GPS tracks and other extras are dropped
        command = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-stats", "-y", "-i", str(source)]
        command += ["-map", f"0:{video['index']}"]
        if audio:
            command += ["-map", f"0:{audio['index']}"]

        if copy_video:
            command += ["-c:v", "copy"]
        else:
            command += ["-c:v", "libx264", "-preset", "fast", "-crf", "23", "-pix_fmt", "yuv420p"]
            if new_size != size:
                command += ["-vf", f"scale={new_size[0]}:{new_size[1]}"]

        command += ["-c:a", "copy"] if copy_audio else ["-c:a", "aac", "-b:a", "192k"]

        command += [
            # No metadata, no chapters
            "-map_metadata", "-1",
            "-map_chapters", "-1",
            # No encoder name or version anywhere in the file
            "-fflags", "+bitexact",
            "-flags:v", "+bitexact",
            "-flags:a", "+bitexact",
            "-metadata:s:v", "encoder=",
            "-bsf:v", "filter_units=remove_types=6",
            # Playback can start before the whole file is downloaded
            "-movflags", "+faststart",
            str(temp),
        ]

        output.parent.mkdir(parents=True, exist_ok=True)
        if subprocess.run(command).returncode != 0:
            raise RuntimeError("ffmpeg failed")

        temp.replace(output)
        result.size_after = output.stat().st_size

    except Exception as error:
        temp.unlink(missing_ok=True)
        result.action = "failed"
        result.note = str(error)

    finally:
        scratch.cleanup()

    return result


# ---------------------------------------------------------------- ClamAV


def warn_if_database_old():
    info = subprocess.run(["clamconf"], capture_output=True, text=True).stdout
    match = re.search(r"daily\.c[lv]d: .* built on (.+)", info)
    if not match:
        print("⚠️  Can't tell how old the ClamAV database is. Run `sudo freshclam` to be sure.")
        return

    built = datetime.strptime(" ".join(match.group(1).split()), "%a %b %d %H:%M:%S %Y")
    age = (datetime.now() - built).days
    if age > DATABASE_MAX_AGE_DAYS:
        print(f"⚠️  ClamAV database is {age} days old. Run `sudo freshclam` to update it.")


def scan(files):
    """Yield (path, verdict) for each file as soon as ClamAV has checked it.

    All files go through one clamscan run, because loading the database is the slow part.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".txt", dir=RESULT_DIR) as file_list:
        file_list.write("\n".join(str(path) for path in files))
        file_list.flush()

        command = ["clamscan", "--no-summary", f"--file-list={file_list.name}"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as scanner:
            for line in scanner.stdout:
                # Example: target/photo.jpg: OK
                path, _, verdict = line.rstrip("\n").rpartition(": ")
                yield Path(path), verdict


# ---------------------------------------------------------------- Main


def parse_size(text):
    try:
        width, height = text.lower().split("x")
        return int(width), int(height)
    except ValueError:
        raise argparse.ArgumentTypeError("use WIDTHxHEIGHT, for example 2560x1600")


def parse_args():
    parser = argparse.ArgumentParser(description="Clean up images and videos before sharing them.")
    parser.add_argument("format", choices=["jpg", "png", "mp4"], help="output format")
    parser.add_argument(
        "--max-size",
        type=parse_size,
        default=DEFAULT_MAX_SIZE,
        metavar="WxH",
        help="downscale anything larger (default: %(default)s)",
    )
    parser.add_argument(
        "--quality",
        type=int,
        default=DEFAULT_JPEG_QUALITY,
        help="JPEG quality, 1-100 (default: %(default)s)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=os.cpu_count(),
        help="images processed in parallel (default: all cores)",
    )
    parser.add_argument("--dry-run", action="store_true", help="show what would happen, change nothing")
    return parser.parse_args()


def check_tools(fmt):
    needed = ["clamscan", "clamconf"] + (["ffmpeg", "ffprobe"] if fmt == "mp4" else [])
    missing = [tool for tool in needed if shutil.which(tool) is None]
    if missing:
        sys.exit(f"❌ Missing tools: {', '.join(missing)}")


def find_files(fmt):
    files = sorted(path for path in TARGET_DIR.rglob("*") if path.is_file())
    images = [path for path in files if path.suffix.lower() in IMAGE_EXTENSIONS]
    if fmt != "mp4":
        return images

    videos = [path for path in files if path.suffix.lower() in VIDEO_EXTENSIONS]
    return videos + [path for path in images if is_animated_file(path)]


def move_into(path, folder):
    destination = folder / path.relative_to(TARGET_DIR)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(path, destination)


def remove_empty_folders(root):
    for folder, _, _ in sorted(os.walk(root), reverse=True):
        if Path(folder) != root and not os.listdir(folder):
            os.rmdir(folder)


def report(result):
    line = f"  {result.action:<10} {result.source.relative_to(TARGET_DIR)}"
    if result.size_after:
        line += f"  {human_size(result.size_before)} → {human_size(result.size_after)}"
    if result.note:
        line += f"  ({result.note})"
    print(line)


def main():
    args = parse_args()

    # From here on all paths are relative, so no message shows where the script lives
    os.chdir(BASE_DIR)
    check_tools(args.format)

    output_dir = RESULT_DIR / args.format
    for folder in (TARGET_DIR, output_dir, OLD_DIR, QUARANTINE_DIR):
        folder.mkdir(parents=True, exist_ok=True)

    files = find_files(args.format)
    if not files:
        print("Nothing to do: no matching files in target/.")
        return 0

    if args.format == "mp4":
        # FFmpeg already uses all cores, so videos go one at a time
        pool = ThreadPoolExecutor(max_workers=1)
        task = partial(process_video, max_size=args.max_size, dry_run=args.dry_run)
    else:
        pool = ProcessPoolExecutor(max_workers=args.jobs)
        task = partial(
            process_image,
            fmt=args.format,
            max_size=args.max_size,
            quality=args.quality,
            dry_run=args.dry_run,
        )

    warn_if_database_old()
    print(f"Scanning {len(files)} files with ClamAV, clean ones are processed right away...")

    unscanned = set(files)
    infected = []
    futures = []
    taken = set()

    # Scanning and processing overlap: each file starts as soon as ClamAV clears it
    with pool:
        for path, verdict in scan(files):
            if path not in unscanned:
                continue

            if verdict in CLEAN_VERDICTS:
                unscanned.remove(path)
                output = unique_output_path(path, output_dir, f".{args.format}", taken)
                future = pool.submit(task, path, output)
                future.add_done_callback(lambda finished: report(finished.result()))
                futures.append(future)

            elif verdict.endswith(" FOUND"):
                unscanned.remove(path)
                infected.append(path)
                print(f"  ⚠️ infected {path.relative_to(TARGET_DIR)}  ({verdict.removesuffix(' FOUND')})")
                if not args.dry_run:
                    move_into(path, QUARANTINE_DIR)

    # Files ClamAV couldn't check stay in target/ untouched
    for path in sorted(unscanned):
        print(f"  ❌ not scanned {path.relative_to(TARGET_DIR)}, left in target/")

    results = [future.result() for future in futures]
    done = [result for result in results if result.action not in ("skipped", "failed")]

    if not args.dry_run:
        for result in done:
            move_into(result.source, OLD_DIR)
        remove_empty_folders(TARGET_DIR)

    counts = Counter(result.action for result in results)
    print("\nDry run, nothing was changed:" if args.dry_run else "\nDone:")
    for action in ACTIONS:
        if counts[action]:
            print(f"  {action:<10} {counts[action]}")
    if infected:
        print(f"  {'infected':<10} {len(infected)}")
    if unscanned:
        print(f"  {'unscanned':<10} {len(unscanned)}")
    if not args.dry_run and done:
        before = sum(result.size_before for result in done)
        after = sum(result.size_after for result in done)
        print(f"  {'size':<10} {human_size(before)} → {human_size(after)}")

    return 1 if counts["failed"] or unscanned else 0


if __name__ == "__main__":
    sys.exit(main())
