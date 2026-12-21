import io
import stat
import tarfile
import zipfile

import pytest

from sec_path_jail.core import PathJailError, audit_archive, safe_extract_tar, safe_extract_zip


def test_tar_symlink_raises_error(tmp_path):
    tar_path = tmp_path / "sym.tar"
    with tarfile.open(tar_path, "w") as tf:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    with pytest.raises(PathJailError):
        safe_extract_tar(tar_path, tmp_path / "out")


def test_audit_catches_absolute_tar_path(tmp_path):
    tar_path = tmp_path / "abs.tar"
    with tarfile.open(tar_path, "w") as tf:
        data = b"pwned"
        info = tarfile.TarInfo("/etc/evil.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    issues = audit_archive(tar_path)
    assert any("/etc/evil.txt" in issue for issue in issues)


def test_zip_symlink_blocked_and_audited(tmp_path):
    zip_path = tmp_path / "sym.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")

    issues = audit_archive(zip_path)
    assert any("link member" in issue for issue in issues)
    with pytest.raises(PathJailError):
        safe_extract_zip(zip_path, tmp_path / "out")
