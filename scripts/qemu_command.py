"""Interpret the accelerator selected by the QEMU test command line."""


def acceleration(command):
    if "-accel" in command:
        return command[command.index("-accel") + 1].split(",", 1)[0]
    if "-enable-kvm" in command:
        return "kvm"
    if "-machine" in command:
        machine = command[command.index("-machine") + 1]
        for field in machine.split(","):
            if field.startswith("accel="):
                return field.removeprefix("accel=")
    return "tcg"
