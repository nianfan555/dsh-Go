package io.github.ccch1mneyyy.dsh_app.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChrootLaunchTest {
    private val root = "/data/user/0/io.github.ccch1mneyyy.dsh_app/files/runtime/rootfs"
    private val native = "/data/app/x/lib/arm64"
    private val su = "/system/bin/su"
    private val command = "echo \$\$ > /tmp/dsh-web.pid; exec /usr/local/bin/dsh web --host 127.0.0.1 --port 3080 --no-open"

    private val binds = listOf(
        "/dev", "/dev/urandom:/dev/random", "/proc", "/proc/self/fd:/dev/fd",
        "/proc/self/fd/0:/dev/stdin", "/proc/self/fd/1:/dev/stdout", "/proc/self/fd/2:/dev/stderr",
        "/sys", "$root/var/lib/dsh-app/empty:/sys/fs/selinux",
        "$root/var/lib/dsh-app/shm:/dev/shm", "/system", "/apex",
    )
    private val guest = listOf("/usr/bin/env", "-i", "HOME=/root", "TZ=Asia/Shanghai", "/bin/sh", "-c", command)

    /** The shell word [ChrootLaunch] builds: single quotes, embedded ones escaped. */
    private fun quoteOf(value: String) = "'" + value.replace("'", "'\\''") + "'"

    private fun proot(bindList: List<String> = binds, tail: List<String> = guest) = listOf(
        "$native/libproot.so", "--kill-on-exit", "--link2symlink", "--sysvipc", "-L", "-0",
        "--rootfs=$root", "--cwd=/root",
    ) + bindList.flatMap { listOf("-b", it) } + tail

    @Test fun theRuntimeTemplateBecomesOneSuCommand() {
        val plan = ChrootLaunch.prepare(root, su, proot())
        assertEquals(su, plan.argv[0])
        assertEquals("-c", plan.argv[1])
        assertEquals(3, plan.argv.size)
        val script = plan.argv[2]
        // chroot(1) gets the new root, then the guest argv as one quoted word each;
        // the cd prefix from --cwd rides inside the last word.
        // `steps` is a List<String>, so the chroot line is one element of the joined
        // script: it starts at a line boundary, not inside an earlier line.
        assertTrue(script.lines().any { it.startsWith("exec chroot " + quoteOf(root) + " ") })
        assertTrue(script.contains("'/usr/bin/env'"))
        assertTrue(script.contains("'TZ=Asia/Shanghai'"))
        assertTrue(script.contains("'/bin/sh' '-c'"))
        // The cd prefix from --cwd is the guest's own last word, not a new argv element.
        assertEquals("cd '/root' || exit 1; $command", plan.guest.last())
        // PRoot's own prefix never reaches the guest.
        assertFalse(script.contains("libproot.so"))
        assertFalse(script.contains("--kill-on-exit"))
        assertFalse(script.contains("--link2symlink"))
        assertEquals(root, plan.rootfs)
        assertEquals(guest.size, plan.guest.size)
    }

    @Test fun bindsBecomeRealMounts() {
        val plan = ChrootLaunch.prepare(root, su, proot())
        val script = plan.argv[2]
        // /system and /apex were binds under PRoot; a chroot mounts them.
        assertTrue(script.contains("mount --bind '/system' $root/system"))
        assertTrue(script.contains("mount --bind '/apex' $root/apex"))
        // Pseudo filesystems are recreated, not bound.
        assertTrue(script.contains("mount -t proc proc $root/proc"))
        assertTrue(script.contains("mount -t sysfs sysfs $root/sys"))
        // The rootfs-as-itself alias is not a mount point.
        assertFalse(script.contains("mount --bind '$root' $root"))
    }

    @Test fun phoneStorageIsMountedWhenPresent() {
        val plan = ChrootLaunch.prepare(root, su, proot(binds + "/storage/emulated/0:/sdcard"))
        assertTrue(plan.argv[2].contains("mount --bind '/storage/emulated/0' $root/sdcard"))
    }

    @Test fun cwdBecomesACdInTheGuestShell() {
        val plan = ChrootLaunch.prepare(root, su, proot())
        // chroot(1) chdirs to the new root; --cwd=/root is restored in the guest shell,
        // which is why the guest's last element carries the prefix.
        assertEquals("cd '/root' || exit 1; $command", plan.guest.last())
        // Nothing inside the guest argv is re-quoted into the shell word a second time.
        assertFalse(plan.argv[2].contains("cd '/root' || exit 1; $command"))
    }

    @Test fun unknownProotFlagsStayOnProot() {
        try {
            ChrootLaunch.prepare(root, su, listOf("$native/libproot.so", "--unknown", "--rootfs=$root", "/usr/bin/env", "-i", "/bin/sh"))
            throw AssertionError("expected Unsupported")
        } catch (_: ChrootLaunch.Unsupported) {
        }
    }

    @Test fun aCommandWithoutEnvStaysOnProot() {
        try {
            ChrootLaunch.prepare(root, su, listOf("$native/libproot.so", "--rootfs=$root", "/bin/sh", "-c", "true"))
            throw AssertionError("expected Unsupported")
        } catch (_: ChrootLaunch.Unsupported) {
        }
    }

    @Test fun noSuMeansNoChroot() {
        assertEquals(ChrootLaunch.NO_ROOT, ChrootLaunch.unavailable(java.io.File(root), 34, "arm64-v8a", null))
        assertEquals(null, ChrootLaunch.suPath { false })
        assertEquals("/system/bin/su", ChrootLaunch.suPath { it == "/system/bin/su" })
    }

    @Test fun stopScriptSignalsTheGuestThroughItsPidFile() {
        val script = ChrootLaunch.stopScript(root)
        assertTrue(script.contains("cat '$root/tmp/dsh-web.pid'"))
        assertTrue(script.contains("kill -TERM"))
        assertTrue(script.contains("kill -KILL"))
        assertTrue(script.contains("rm -f '$root/tmp/dsh-web.pid'"))
    }
}
