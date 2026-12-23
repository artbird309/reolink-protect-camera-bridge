# Contributing

Issues and pull requests are welcome. This is a side project, so it might take me a while to get to them.

If you tested with another camera, please say which model, its firmware version, and your Protect version.

## Checks

With [uv](https://docs.astral.sh/uv/) and ffmpeg 6.1 or newer installed:

```bash
uv sync
uv run ruff check src tests
uv run ty check src
uv run pytest
```

The versions are set in `pyproject.toml`. After changing one, run `uv lock` and include `uv.lock` in the commit.

GitHub runs the same checks on every pull request.

## Where things are

Everything is in `src/reolink_protect_camera_bridge/`:

- `cli.py` starts everything.
- `data/profiles/` has one file per UniFi model. To add a model, copy one and change its values.
- `detections.py` turns the camera's events into Protect detections. A different source of detections would connect through `events.py`, the same way.

## Using AI

AI tools are welcome here. Much of this project was written with Claude. If you used one, please:

- say so in the pull request, with the tool's name and roughly what it did. A `Co-Authored-By` line in the commit is fine too.
- read and understand what you send, and be ready to answer questions about it. You are responsible for it, however it was written.
- test it, and say how. If you couldn't test it with a real camera, say that too.

## Code from other projects

Say where it came from at the top of the file, and add it to `NOTICE`. Its license has to allow use in an Apache 2.0 project.
