use browserd_sandbox::CgroupLimits;
use nix::sys::statfs::{CGROUP2_SUPER_MAGIC, statfs};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) struct Cgroups {
    root: PathBuf,
    limits: CgroupLimits,
    _exclusive: File,
}

impl Cgroups {
    pub fn open(root: &Path, limits: CgroupLimits) -> io::Result<Arc<Self>> {
        if !root.is_absolute()
            || root == Path::new("/sys/fs/cgroup")
            || root != root.canonicalize()?
            || statfs(root)?.filesystem_type() != CGROUP2_SUPER_MAGIC
        {
            return Err(io::Error::other(
                "Kitesurf requires a delegated cgroup v2 directory",
            ));
        }
        let exclusive = File::open(root)?;
        exclusive.try_lock().map_err(io::Error::from)?;
        let controllers = fs::read_to_string(root.join("cgroup.subtree_control"))?;
        if !["cpu", "memory", "pids"]
            .iter()
            .all(|c| controllers.split_whitespace().any(|v| v == *c))
        {
            return Err(io::Error::other(
                "delegate cpu, memory and pids controllers to the Kitesurf worker",
            ));
        }
        let hierarchy = Arc::new(Self {
            root: root.to_owned(),
            limits,
            _exclusive: exclusive,
        });
        // The lock excludes another active worker. Only reap exact session directories from
        // an earlier process incarnation within this worker's private delegation.
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix("kitesurf-"))
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                continue;
            };
            if name.to_str() != Some(&format!("kitesurf-{id}")) || !entry.file_type()?.is_dir() {
                continue;
            }
            Group {
                path: entry.path(),
                _owner: hierarchy.clone(),
            }
            .retire()?;
        }
        Ok(hierarchy)
    }

    pub fn create(self: &Arc<Self>, id: Uuid) -> io::Result<Group> {
        let path = self.root.join(format!("kitesurf-{id}"));
        fs::create_dir(&path)?;
        let group = Group {
            path,
            _owner: self.clone(),
        };
        for (controller, value) in self.limits.controller_values() {
            fs::write(group.path.join(controller), value)?;
        }
        Ok(group)
    }
}

pub(super) struct Group {
    path: PathBuf,
    _owner: Arc<Cgroups>,
}

impl Group {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn retire(&self) -> io::Result<()> {
        let populated = self.path.join("cgroup.events");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match fs::read_to_string(&populated) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
                Ok(events) if events.lines().any(|line| line == "populated 0") => {
                    match fs::remove_dir(&self.path) {
                        Ok(()) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                        Err(e) => return Err(e),
                    }
                }
                Ok(_) => fs::write(self.path.join("cgroup.kill"), "1")?,
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Kitesurf cgroup retirement pending",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = self.retire();
    }
}
