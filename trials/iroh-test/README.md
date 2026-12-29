# Direct connection test

Finds out whether two devices behind routers reach each other directly with [iroh](https://github.com/n0-computer/iroh),
or only through a relay, and how fast. A trial for the hub, not part of the app.

1. Start it on the first device and press Enter. It shows a code and waits.
2. Start it on the second device, in another network, and paste the code.

The second device tests for about two minutes and moves up to 20 MB of made-up data. During the last minute you can
switch it to another network, to see whether the connection survives.

It uses the public relays of iroh's makers. They see the addresses of both devices, but not the contents. It does not
publish the devices anywhere, and does not ask the router to open a port. Whoever has the code can run the test
against the first device while it waits, and nothing else.

The result is saved as `iroh-test-report.txt` in the current folder. It holds no addresses.

`ci-test.sh` simulates routers on Linux and uses a relay of our own with a certificate it made itself.
