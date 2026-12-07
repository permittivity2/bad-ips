# The old address

Served at `https://projects.thedude.vip/bad-ips/` (node prod-homelab45, `/var/www/projects.thedude.vip/bad-ips/`)
since the project moved to https://projects.silverliningsllc.com/bad-ips/ on 2026-12-07: every page forwards to its
new home and `install.sh` runs the installer from there. Publish with

    rsync -rlv scripts/old-site/ --exclude=README.md 10.20.2.189:/var/www/projects.thedude.vip/bad-ips/

The real site is `website/` (published by `build-package.sh --deploy`).
