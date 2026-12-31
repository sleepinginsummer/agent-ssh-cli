//! 回环服务的文件系统只存内存，不解析本机路径，也不接触用户文件。
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default, Clone)]
pub struct Files(pub Arc<Mutex<HashMap<String, Vec<u8>>>>);

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusCode> {
        Ok(Name {
            id,
            files: vec![File::dummy(path)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusCode> {
        let files = self.0.lock().unwrap();
        let mut attrs = FileAttributes::default();
        let dir = path == "/";
        attrs.set_dir(dir);
        attrs.set_regular(!dir);
        attrs.size = Some(if dir {
            0
        } else {
            files.get(&path).ok_or(StatusCode::NoSuchFile)?.len() as u64
        });
        attrs.mtime = Some(100);
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, StatusCode> {
        self.stat(id, handle).await
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        let mut files = self.0.lock().unwrap();
        if flags.contains(OpenFlags::CREATE) {
            files.entry(path.clone()).or_default();
        }
        let bytes = files.get_mut(&path).ok_or(StatusCode::NoSuchFile)?;
        if flags.contains(OpenFlags::TRUNCATE) {
            bytes.clear();
        }
        Ok(Handle { id, handle: path })
    }

    async fn read(
        &mut self,
        id: u32,
        path: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, StatusCode> {
        let files = self.0.lock().unwrap();
        let file = files.get(&path).ok_or(StatusCode::NoSuchFile)?;
        let start = offset as usize;
        if start >= file.len() {
            return Err(StatusCode::Eof);
        }
        let end = file.len().min(start.saturating_add(len as usize));
        Ok(Data {
            id,
            data: file[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        path: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, StatusCode> {
        let mut files = self.0.lock().unwrap();
        let file = files.get_mut(&path).ok_or(StatusCode::NoSuchFile)?;
        let end = (offset as usize)
            .checked_add(data.len())
            .filter(|end| *end <= 8 * 1024 * 1024)
            .ok_or(StatusCode::Failure)?;
        file.resize(file.len().max(end), 0);
        file[offset as usize..end].copy_from_slice(&data);
        Ok(ok(id))
    }

    async fn close(&mut self, id: u32, _: String) -> Result<Status, StatusCode> {
        Ok(ok(id))
    }

    async fn remove(&mut self, id: u32, path: String) -> Result<Status, StatusCode> {
        self.0
            .lock()
            .unwrap()
            .remove(&path)
            .ok_or(StatusCode::NoSuchFile)?;
        Ok(ok(id))
    }

    async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Status, StatusCode> {
        let mut files = self.0.lock().unwrap();
        let file = files.remove(&from).ok_or(StatusCode::NoSuchFile)?;
        files.insert(to, file);
        Ok(ok(id))
    }
}
