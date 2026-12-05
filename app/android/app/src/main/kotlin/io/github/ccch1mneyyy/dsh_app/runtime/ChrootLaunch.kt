package io.github.ccch1mneyyy.dsh_app.runtime

import java.io.File

/**
 * Real-root chroot launch: the same prepared guest command as PRoot, run by
 * `chroot(1)` from a root shell instead of traced by `libproot.so`.
 *
 * Why it needs root: `chroot(2)` requires CAP_SYS_CHROOT, which an Android app
 * process does not have. The command therefore goes through `su -c` (Magisk /
 * KernelSU / APatch), the same channel
 * [io.github.ccch1mneyyy.dsh_app.phone.background.RootCommands] already uses.
 *
 * What PRoot did that must now be real:
 * - `-b host:guest` binds become actual mounts ([mountSteps]).
 * - `--link2symlink` fake hard links must be turned into files first
 *   ([L2sMigration], the same migration the Direct launch uses).
 * - `/dev` layout, which PRoot shimmed, must exist in the rootfs.
 *
 * The guest runs as uid 0, so [RuntimeProcessOwnership] cannot attribute its
 * processes by uid. [stopCommand] stops it through the pid file the launch
 * command writes, in the same root shell.
 */
object ChrootLaunch {
    /** Fallback reasons, shaped like [TawcrootLaunch]'s constants. */
    const val FAILED = "chrootFailed"
    const val UNSUPPORTED = "chrootUnsupported"
    const val NO_ROOT = "chrootNoRoot"
    const val API_TOO_OLD = "chrootApiTooOld"
    const val MISSING_RUNTIME = "chrootRuntimeMissing"

    /** The `su` binaries Magisk, KernelSU and APatch install. */
    private val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/debug_ramdisk/su", "/apex/com.android.adb/bin/su",
    )

    /** Guest pid file, relative to the rootfs; the launch command writes it. */
    const val PID_FILE = "tmp/dsh-web.pid"

    data class Plan(
        /** One `su` argument list: every step below, then the guest command. */
        val argv: List<String>,
        val rootfs: String,
        val guest: List<String>,
    )

    class Unsupported(reason: String) : IllegalArgumentException("chroot: unsupported launch ($reason)")

    /**
     * Availability. Everything here is local file state; an `su` grant is only
     * proven by the launch itself, which falls back to PRoot when it fails.
     */
    fun unavailable(rootfs: File, apiLevel: Int, abi: String, su: String?): String? = when {
        apiLevel < 26 -> API_TOO_OLD
        su == null -> NO_ROOT
        abi !in setOf("arm64-v8a", "x86_64") -> UNSUPPORTED
        !File(rootfs, "usr/sbin/chroot").canExecute() && !File(rootfs, "usr/bin/chroot").canExecute() -> MISSING_RUNTIME
        !File(rootfs, "bin/sh").exists() -> MISSING_RUNTIME
        else -> null
    }

    /**
     * First `su` on this device; null when the phone is not rooted.
     *
     * Presence, not `canExecute`: the app runs in an untrusted SELinux domain, where
     * `access(X_OK)` on the root manager's su is denied under Enforcing even though
     * `su -c` itself is allowed (that is the whole point of a root manager). The launch
     * is what proves su really works, and a failed launch falls back to PRoot.
     */
    fun suPath(probe: (String) -> Boolean = { File(it).exists() }): String? =
        SU_PATHS.firstOrNull(probe)

    /**
     * Lifts the PRoot prefix and its `-b` binds out of the prepared command and
     * reuses the rest (`/usr/bin/env -i`, the guest environment and the guest
     * command) verbatim, so overlays, `--patch` arguments and the pid echo stay
     * identical to a PRoot start.
     */
    fun prepare(rootfs: String, su: String, prootArgv: List<String>): Plan {
        if (!absolutePath(rootfs)) throw Unsupported("rootfs")
        if (!absolutePath(su)) throw Unsupported("su")
        val envAt = prootArgv.indexOf("/usr/bin/env")
        if (envAt < 1 || prootArgv.getOrNull(envAt + 1) != "-i" || envAt + 2 >= prootArgv.size) {
            throw Unsupported("command")
        }
        val binds = mutableListOf<Pair<String, String>>()
        var guestCwd = "/"
        // argv[0] is the PRoot binary itself; everything between it and /usr/bin/env is
        // the PRoot prefix, its flags and its binds.
        var at = 1
        while (at < envAt) {
            val arg = prootArgv[at]
            when {
                arg == "-b" || arg == "--bind" -> {
                    val value = prootArgv.getOrNull(at + 1) ?: throw Unsupported("bind")
                    binds += splitBind(value)
                    at += 2
                }
                arg.startsWith("--bind=") -> {
                    binds += splitBind(arg.substringAfter('='))
                    at++
                }
                arg.startsWith("--cwd=") -> {
                    guestCwd = arg.substringAfter('=').ifEmpty { "/" }
                    at++
                }
                arg.startsWith("--rootfs=") || arg.startsWith("--kill-on-exit") ||
                    arg.startsWith("--link2symlink") || arg.startsWith("--sysvipc") ||
                    arg == "-L" || arg == "-0" || arg == "-l" || arg == "-r" || arg == "-w" -> at++
                // An unknown flag would change what the guest sees; refuse rather than drop it.
                else -> throw Unsupported("flag:$arg")
            }
        }
        if (!absolutePath(guestCwd)) throw Unsupported("cwd")
        val guest = withGuestCwd(prootArgv.drop(envAt), guestCwd)
        val steps = mountSteps(rootfs, binds)
        // The guest command is the same argv chroot(1) gets after the new root.
        // Build the launcher as one string first: `steps + "a" + "b"` would append each
        // piece as its own list element, splitting the command across lines.
        val launcher = "exec chroot " + quote(rootfs) + " " + guest.joinToString(" ") { quote(it) }
        val script = (steps + launcher).joinToString("\n")
        // `su -c` takes exactly one shell command on Magisk, KernelSU and APatch.
        return Plan(listOf(su, "-c", script), rootfs, guest)
    }

    /**
     * `chroot(1)` chdirs to the new root, while PRoot had `--cwd=/root`. The guest
     * shell is already `/bin/sh -c "<script>"`, so the directory is set there.
     */
    private fun withGuestCwd(guest: List<String>, cwd: String): List<String> {
        if (cwd == "/") return guest
        val shAt = guest.indexOf("/bin/sh")
        if (shAt < 0 || guest.getOrNull(shAt + 1) != "-c" || shAt + 2 != guest.lastIndex) return guest
        val script = guest.last()
        return guest.dropLast(1) + ("cd " + quote(cwd) + " || exit 1; " + script)
    }

    private fun splitBind(value: String): Pair<String, String> {
        val parts = value.split(':')
        require(parts.size in 1..2 && parts.all { File(it).isAbsolute }) { "chroot: unsupported bind" }
        val host = parts[0]
        val guest = parts.getOrElse(1) { parts[0] }.trimEnd('/').ifEmpty { "/" }
        require(guest != "/") { "chroot: root-overriding bind is unsupported" }
        return host to guest
    }

    /**
     * Everything a chroot needs that PRoot only needed `-b` for. Idempotent: a
     * re-launch after a kill finds the mounts already there.
     */
    private fun mountSteps(rootfs: String, binds: List<Pair<String, String>>): List<String> {
        val r = rootfs
        val lines = mutableListOf<String>()
        lines += "mkdir -p ${quote("$r/proc")} ${quote("$r/sys")} ${quote("$r/dev")} ${quote("$r/tmp")} ${quote("$r/run")} 2>/dev/null"
        lines += "mountpoint -q $r/proc 2>/dev/null || mount -t proc proc $r/proc 2>/dev/null"
        lines += "mountpoint -q $r/sys 2>/dev/null || mount -t sysfs sysfs $r/sys 2>/dev/null"
        for (guest in listOf("/dev/pts", "/dev/shm")) {
            lines += "mkdir -p $r$guest 2>/dev/null"
        }
        lines += "mountpoint -q $r/dev/pts 2>/dev/null || mount -t devpts -o mode=620,ptmxmode=666 devpts $r/dev/pts 2>/dev/null"
        lines += "mountpoint -q $r/dev/shm 2>/dev/null || mount -t tmpfs -o mode=1777 tmpfs $r/dev/shm 2>/dev/null"
        lines += "for n in null zero full random urandom tty ptmx; do [ -e /dev/\$n ] && [ ! -e $r/dev/\$n ] && cp -a /dev/\$n $r/dev/\$n 2>/dev/null; done"
        lines += "[ -e $r/dev/fd ] || ln -s /proc/self/fd $r/dev/fd 2>/dev/null"
        lines += "[ -e $r/dev/stdin ] || ln -s /proc/self/fd/0 $r/dev/stdin 2>/dev/null"
        lines += "[ -e $r/dev/stdout ] || ln -s /proc/self/fd/1 $r/dev/stdout 2>/dev/null"
        lines += "[ -e $r/dev/stderr ] || ln -s /proc/self/fd/2 $r/dev/stderr 2>/dev/null"
        // PRoot masked /sys/fs/selinux with an empty directory; a chroot mounts over it.
        lines += "mkdir -p $r/var/lib/dsh-app/empty 2>/dev/null"
        lines += "mountpoint -q $r/sys/fs/selinux 2>/dev/null || mount --bind $r/var/lib/dsh-app/empty $r/sys/fs/selinux 2>/dev/null"
        // The prepared binds, as real mounts. The rootfs-as-itself alias is not one.
        for ((host, guest) in binds) {
            if (guest == "/dev" || guest == "/proc" || guest == "/sys") continue
            if (host.trimEnd('/') == r.trimEnd('/')) continue
            lines += "mkdir -p $r$guest 2>/dev/null"
            lines += "mountpoint -q $r$guest 2>/dev/null || mount --bind ${quote(host)} $r$guest 2>/dev/null"
        }
        return lines
    }

    /**
     * Stops a chroot guest. The launch script ends in `exec chroot ...`, so the pid
     * file holds the guest itself; `su` is only its parent and destroying the local
     * `su` process would orphan the guest. The same root shell signals it instead.
     */
    fun stopScript(rootfs: String, pidFile: String = PID_FILE): String = listOf(
        "pid=\$(cat ${quote("$rootfs/$pidFile")} 2>/dev/null)",
        "if [ -n \"\$pid\" ]; then",
        "  kill -TERM \"\$pid\" 2>/dev/null",
        "  i=0; while kill -0 \"\$pid\" 2>/dev/null && [ \$i -lt 50 ]; do sleep 0.1; i=\$((i+1)); done",
        "  kill -KILL \"\$pid\" 2>/dev/null",
        "fi",
        "rm -f ${quote("$rootfs/$pidFile")} 2>/dev/null",
        "exit 0",
    ).joinToString("\n")

    /**
     * A host path this object may hand to `su -c`: absolute, with no `:` (a bind
     * separator), newline or NUL, and no `.`/`..` components to re-root it.
     */
    private fun absolutePath(value: String): Boolean =
        value.startsWith('/') && value != "/" &&
            value.none { it == ':' || it == '\n' || it == '\u0000' } &&
            value.substring(1).split('/').all { it.isNotEmpty() && it != "." && it != ".." }

    /** One shell word, safe for the `su -c` string every root manager accepts. */
    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
