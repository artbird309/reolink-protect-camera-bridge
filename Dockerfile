# Both images are pinned by digest. uv is only used during the build and isn't in the finished image.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

# ffmpeg comes from Debian. The published image is rebuilt every month for the updates to it and to the rest of Debian.
# If you build your own, do that now and then with `--no-cache`: a normal build reuses this layer with the old versions.
# ffmpeg 6.1 or newer is needed for H.265 in FLV.
# python3-listen is a copy with the capability to listen on 443, which only `adoption.mode: discover` needs. It is a
# separate file because a program with a file capability can't start at all in a container that drops it.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ffmpeg libcap2-bin \
    && cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/python3-listen \
    && setcap cap_net_bind_service=+ep /usr/local/bin/python3-listen \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && groupadd --gid 10002 bridge \
    && useradd --uid 10002 --gid bridge --no-create-home --home-dir /state --shell /usr/sbin/nologin bridge \
    && install -d -m 0700 -o bridge -g bridge /state

# Exactly the versions in uv.lock, checked by hash, into the image's own Python. --inexact leaves pip in place.
COPY pyproject.toml uv.lock /tmp/build/
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    UV_PROJECT_ENVIRONMENT=/usr/local UV_PYTHON_DOWNLOADS=never \
    uv sync --project /tmp/build --locked --no-dev --no-install-project --no-build --inexact --no-cache \
    && rm -rf /tmp/*

COPY LICENSE NOTICE /app/
COPY src/reolink_protect_camera_bridge /app/reolink_protect_camera_bridge
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

USER bridge
ENTRYPOINT ["python3", "-m", "reolink_protect_camera_bridge"]
CMD ["run"]
