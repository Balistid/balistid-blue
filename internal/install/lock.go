package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// lockNames are the shell's startup files and authorized_keys, relative to the home: the installer sets each that
// exists immutable (ADR 0099). A directory is not locked: its parent's rename gets past it (pilot #364).
var lockNames = []string{".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login",
	".profile", ".ssh/authorized_keys"}

// fsImmutableFL is FS_IMMUTABLE_FL of linux/fs.h, which x/sys/unix does not name.
const fsImmutableFL = 0x10

// lockStartup sets each existing lockNames file of the account immutable through cfg.SetImmutable and returns them: a
// regular file of the account's uid, opened in the home without following a link. An absent name is skipped.
func lockStartup(cfg Config, home *os.Root, a Account) ([]decoy.Locked, error) {
	var locked []decoy.Locked
	for _, name := range lockNames {
		f, err := home.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) { // a link cannot be locked (ADR 0099)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("step lock ~/%s: %w", name, unnamed(err))
		}
		fi, err := f.Stat()
		if err == nil {
			s, _ := fi.Sys().(*syscall.Stat_t)
			switch {
			case !fi.Mode().IsRegular():
				err = errors.New("not a regular file")
			case int64(s.Uid) != int64(a.UID):
				err = errors.New("not the user's")
			default:
				err = cfg.SetImmutable(f)
				locked = append(locked, decoy.Locked{Path: path.Join(a.Home, name), Ino: s.Ino})
			}
		}
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, fmt.Errorf("step lock ~/%s: %w", name, unnamed(err))
		}
	}
	return locked, nil
}

// setImmutable adds the immutable attribute to f's others (root's CAP_LINUX_IMMUTABLE), as `chattr +i` does.
func setImmutable(f *os.File) error {
	fd := int(f.Fd())
	flags, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
	if err != nil {
		return fmt.Errorf("get flags: %w", err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, int(flags|fsImmutableFL)); err != nil {
		return fmt.Errorf("set immutable: %w", err)
	}
	return nil
}
