# Old switch test

Finds out whether the app's built-in SSH client (russh) can work with an old switch, and which old methods it needs.
A trial for the hub, not part of the app.

    switch-test 192.0.2.10

It lists what the switch offers, connects with the app's settings of today, connects with old methods allowed, and logs
in once if you give a user name. It opens a terminal to see whether the prompt arrives, but sends no command and changes
nothing on the switch.

The result is shown and saved as `switch-test-report.txt` in the current folder. It holds no address, user name or
password.
