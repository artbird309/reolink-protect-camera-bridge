# reolink-protect-camera-bridge

Adopts a Reolink, or another camera with RTSP, into UniFi Protect as an emulated UniFi camera, without re-encoding the main stream. Meant for cameras Protect won't pair with an AI Port, such as ones wider than 3840 pixels.

It is made for Reolink cameras: their own person, vehicle and animal detections become Protect smart detections, with boxes. For another brand, set `camera.type: generic`: it gets video and sound only. With `detections: onvif` it can also pass on its events, once their names are listed under `event_names` (`listen` shows them), but without boxes. Give it the address of the camera itself. Recorders and hubs are untested, and the bridge currently only supports channel 0 (the first camera) on port 9000.

The bridge does no detection of its own. It only passes on the person, vehicle and animal events the camera sends, so there are no sound or speech detections.

Unofficial: not affiliated with, endorsed by, or supported by Ubiquiti or Reolink. UniFi and UniFi Protect are trademarks of Ubiquiti Inc.

**Proof of concept.** Tested with two cameras (both Reolink Duo Floodlight) on one console (first-generation UNVR, Protect 7.4.119): live view, recording, sound, and person, vehicle and animal detections with boxes.

Included, but not yet tried on real hardware: other camera models and brands, an H.264 main stream, and click-to-adopt (`discover`).

## Built on

Most of the hard work was done by others. This project joins their work together for one use:

- [g6emu](https://github.com/andrevus/g6emu) by andrevus: the base of this code. The emulated camera, its adoption, the connection to Protect and the video path are adapted from it.
- [reolink-unifi-protect](https://github.com/woutersteegers/reolink-unifi-protect) by Wouter Steegers, with work from the [andy83-projects fork](https://github.com/andy83-projects/reolink-unifi-protect): did this for Reolink cameras first, with H.265 passed through and the camera's own detections as moving boxes. The detection messages, the G5 Pro model values and part of the video code come from it.
- [unifi-cam-proxy](https://github.com/keshavdv/unifi-cam-proxy) by Keshav Varma: other brands' cameras in UniFi Protect, and the project reolink-unifi-protect started from.
- [Keystone](https://github.com/seeARMS/keystone) by Colin Armstrong and contributors: a virtual AI Key and AI Port. The discovery, certificate and connection code comes from it by way of g6emu, and part of that from [unifi-protect-local-ai](https://github.com/Olli0103/unifi-protect-local-ai) by Olli0103.
- [nodelink-js](https://github.com/apocaliss92/nodelink-js) by apocaliss92: how Reolink's port 9000 protocol works, and the decoder for the camera's boxes.
- [pyunifiwire](https://github.com/rjmotion/pyunifiwire) and [finch](https://github.com/rjmotion/finch) by rjmotion: Protect's camera protocol written down, and the origin of the H.265 code.
- [reolink_aio](https://github.com/starkillerOG/reolink_aio) by starkillerOG: the library behind Home Assistant's Reolink integration, for facts about Reolink's events and protocol.

`NOTICE` lists which files come from where, with the licenses.

## Before you use it

- It poses as a UniFi camera over an undocumented protocol. A Protect update can break it at any time, and Ubiquiti won't help you with it. Don't make it the only recording of anything that matters.
- It trusts the certificate the console shows on the first connection, and from then on only that one. Set `console.fingerprints` for every port (7442, 7444 and 6666) to check it from the start. This shows one: `openssl s_client -connect <console>:7442 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`. The adoption token goes over that first connection too.
- The video goes to the console unencrypted (port 7550), as other cameras' RTSP does. Whoever is in between can watch.
- The camera password is in a file on the host. RTSP can also send it readable over the network if whatever answers at the camera's address asks for that. Give the bridge its own camera account, with viewing rights only and a password you use nowhere else, and preferably keep cameras on their own network.
- With `camera.video: rtsp`, boxes can run ahead of the picture, by up to about a second on the camera tested: it delays its RTSP video by a varying amount, but not its boxes. The default for a Reolink, `video: reolink`, avoids that.

## Install

Needs Docker with Compose. On the camera, turn on RTSP and ONVIF first (on a Reolink: in its port settings). Then:

```bash
git clone https://github.com/artbird309/reolink-protect-camera-bridge.git
cd reolink-protect-camera-bridge
cp docker-compose.example.yml docker-compose.yml
cp config.example.yaml config.yaml                        # then edit it: controller, camera, name
sudo install -d -m 0700 -o 10002 -g 10002 state secrets   # the user inside the container
sudo install -m 0600 -o 10002 -g 10002 /dev/null secrets/camera_password
sudo install -m 0600 -o 10002 -g 10002 /dev/null secrets/adoption_token
sudo nano secrets/camera_password                         # the password exactly as it is
docker compose run --rm camera-bridge check               # reads the camera; doesn't contact Protect
sudo nano secrets/adoption_token                          # how to get it: "Adoption" below. Lasts about 60 minutes
docker compose up -d
```

`config.example.yaml` documents every setting. Codec, size and frame rate are read from the camera. `listen` and `boxes` in place of `check` log what the camera reports over ONVIF, and the boxes a Reolink sends.

To update: `docker compose pull && docker compose up -d`. Your `config.yaml`, `state/` and `secrets/` stay as they are.

`latest` is the newest version, rebuilt every month for Debian's and ffmpeg's updates. To stay on one version, use its tag, such as `0.1.0`. The image is for Intel and AMD machines (amd64).

To build it yourself, use `build: .` in place of `image` in `docker-compose.yml`, and update with `git pull && docker compose build --no-cache && docker compose up -d`.

To remove it: remove the camera in Protect, run `docker compose down`, then `sudo rm -r state secrets`.

## Adoption

Use `token` if everything runs on one host, such as several cameras or [Keystone](https://github.com/seeARMS/keystone) next to the bridge: `discover` needs an extra address for every camera. A token is needed only once per camera.

- `token` (default): an admin opens `https://<console>/proxy/protect/api/cameras/manage-payload` while logged in and saves the result in the token file. The bridge only dials out (7442 and 7550, plus 7444 or 6666 for snapshots). It listens on nothing and needs no address of its own. Tokens expire after about 60 minutes; the file is read again on every attempt, and an adopted camera reconnects without it. If a new token isn't picked up, restart the bridge. You can empty the file after adoption, but don't delete it: Docker won't create the container without it.
- `discover`: click-to-adopt in Protect, without a token. Protect always contacts a camera on port 443, so each bridge needs its own extra IP address on the host (`bind_ip`), where it listens on 443/tcp and 10001/udp. The end of `docker-compose.example.yml` shows what else to change. If Keystone's AI Port runs on the same host, set `aiport.bind_host` in Keystone's config, because by default it takes port 443 on every address.

For another camera, make another copy of this folder, with its own `config.yaml`, `state/` and `secrets/`, and give the service in `docker-compose.yml` another name and `container_name`.

To change the model, change `profile` (and `firmware`, if you set it) and restart the bridge. Protect shows the new model and keeps the camera's name and settings.

If you change the resolution, frame rate or codec on the camera, restart the bridge so it picks up the new settings.

To start over with a camera, remove it in Protect and stop the bridge before deleting its identity:

```bash
docker compose down
sudo rm state/identity.json
sudo nano secrets/adoption_token                          # a fresh token
docker compose up -d
```

If the console's certificate changes, run `sudo sh -c 'rm state/console-*.sha256'`.

Protect's firmware Update button only changes the version the bridge reports: nothing is installed. Its Revert button is not supported, and the bridge stays on the version it has.

ffmpeg gets the RTSP login on stdin, so it never shows in `ps`. The password is stored as plain text in `secrets/`, so root and anyone who can use Docker on the host can read it. The permissions set during the install keep other users out.

Want to help or change the code? See [CONTRIBUTING.md](CONTRIBUTING.md).

Licenses: `LICENSE`, `NOTICE`. The image also contains Python and Debian packages under their own licenses, including ffmpeg (GPL). Debian has their source on [snapshot.debian.org](https://snapshot.debian.org/).
