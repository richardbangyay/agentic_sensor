# Working with a Windows laptop

The installer's files stay in `C:\aegis-laptop-kit`, and only administrators can change them. Run the commands below in that
folder, in a window opened with **Terminal (Admin)**.

## Install without the page

This way uses Wazuh's enrollment password and needs port 1515 open to the laptop. Copy the `deploy` folder to the laptop, then:

`powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\install.ps1`

It asks for the server's address and the password. Running it again is safe: it repairs the settings and scripts.

## Run the test attack

`powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\attack.ps1`

It imitates password guessing, a hidden administrator, a scheduled task, a hidden PowerShell command and a virus (the harmless
EICAR test file). It turns nothing off, downloads nothing and contacts no other computer. It only runs where the installer was
used, after you type the laptop's name. With agentic_soc connected, each run costs about US$2 to 3 of Claude credit. Add
` -Cleanup` to remove every trace of it.

## Isolation

The normal way to end it is **Undo** in the console that approved it. If the laptop is stuck:

`powershell -ExecutionPolicy Bypass -File C:\ProgramData\AegisLab\local-release.ps1`

Then press Undo in the console as well, so that the record matches.

## Remove the sensor

`powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\uninstall.ps1`

It ends any isolation, removes everything, and puts the firewall and Windows' own settings back. An account that was disabled
from the console stays disabled, so undo that first. The server lists the laptop as offline until it is removed there.

## If it does not work

| You see | Do this |
|---|---|
| "This code was already used or has expired" | Click **Add a device** again for a new one |
| "is already online" | Another computer has that name, or this laptop is still connected. Restart it and use a new code |
| "This laptop is isolated" | Undo the isolation first |
| "could not add this computer" | Check that Wazuh is running and that `windows-group.sh load` was run |
| "enrolled but not connected yet" | Check that the server is on and lets the laptop in on port 1514 |
| "The lab did not accept this laptop" | Check the password, port 1515, and that the name is not already on the server |
| "already has Sysmon" or "already has a Wazuh agent" | The laptop had it before. Remove it, or use another laptop |

## Rebranding

Change the sensor's name in `common.ps1` and `local-release.ps1`, and the page's with `AEGIS_PRODUCT_NAME`.
