# xone db segments index

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
The offset index of the segment files (SegIdx) against the committed manifest: block range and entry count of each segment, one entry per block, offsets rising inside a file, each pointing at the frame of its block. Exit 1 if an entry is missing, out of range or wrong.

Usage: xone db segments index [OPTIONS]

Options:
      --datadir <dir>


      --verify
          Also read each frame and check its CRC-32C.

      --json
          One JSON object instead of a table.

  -h, --help
          Print help
```
