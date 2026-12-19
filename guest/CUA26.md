# Optional Spacesd

Configure Spacesd independently of SSH bootstrap. Require token authentication and bind only to `127.0.0.1:3211` inside the Guest.
Keep the port off the bridged network and disable port forwarding.

Run `sudo lsof -nP -iTCP:3211 -sTCP:LISTEN` before and after reboot.
If any listener uses a wildcard or non-loopback address, fix the source image before deployment. Leave TCC unchanged.
