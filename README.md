# script-images

A script that cleans up images and videos before you share them.

## What it does

- Converts images to JPG or PNG, videos and animated images to MP4 (H.264 + AAC)
- Downscales anything larger than 2560×1600
- Removes all metadata: EXIF, GPS, XMP, ICC profiles, comments, encoder tags
- Applies EXIF rotation before removing it, so photos stay upright
- Copies JPEGs and H.264 videos without re-encoding when only metadata needs to go
- Scans every file with ClamAV and moves infected ones to quarantine

## Dependencies

- Python 3.13+
- Pillow
- pillow-heif (for HEIC)
- FFmpeg
- ClamAV

## Usage

Put files into `target/`, then run:

```shell
python3 process.py jpg    # Images to JPG
python3 process.py png    # Images to PNG
python3 process.py mp4    # Videos and animated images to MP4
```

Or with [uv](https://docs.astral.sh/uv/), which installs the Python dependencies itself:

```shell
uv run process.py jpg
```

Results go to `result/<format>/`, originals to `result/old/`, infected files to `result/quarantine/`.

Options: `--max-size 1920x1080`, `--quality 90`, `--jobs 4`, `--dry-run`. See `--help`.

## License

MIT
