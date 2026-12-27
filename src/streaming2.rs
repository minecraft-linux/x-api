use std::cmp::max;
use std::cmp::min;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::ErrorKind;
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::{Deref, Div};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aes::cipher::KeyInit;
use aes::{Aes128Dec, Aes128Enc};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use msixvc::streaming_ntfs::collect_ntfs_stream_layouts;
use msixvc::xvd::SyncSubstream;
use msixvc_common::parse::{BinaryParse, BinaryTryParse};
use reqwest::Client;
use reqwest::header::RANGE;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zerocopy::IntoBytes;

use msixvc::crypt::{TweakGenerator, decrypt_page_xts};
use msixvc::layout::{PAGE_SIZE, Pages};
use msixvc::models::xvd::layout::{HASH_ENTRY_LENGTH, HashTreeLevel, XvdLayout};
use msixvc::models::xvd::{
    HASH_ENTRIES_IN_PAGE, XvcInfo, XvcRegionFlags, XvcRegionHeader, XvcRegionId,
    XvcRegionSpecifier, XvdHashEntry, XvdHeader, XvdSegmentMetadataHeader,
    XvdSegmentMetadataSegment, XvdSegmentMetadataSegmentFlags, XvdUserDataHeader,
    XvdUserDataPackageFileEntry, XvdUserDataPackageFilesHeader,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn start_stream(
    client: &Client,
    url: &str,
    stall_timeout: Duration,
    start: usize,
    end: usize,
) -> Option<impl futures_core::Stream<Item = reqwest::Result<Bytes>>> {
    let mut req = client.get(url);
    let status_code = if end != 0 {
        req = req.header(RANGE, format!("bytes={start}-{end}"));
        206
    } else if start != 0 {
        req = req.header(RANGE, format!("bytes={start}-"));
        206
    } else {
        200
    };
    if let Ok(Ok(Ok(response))) = timeout(stall_timeout, req.send())
        .await
        .map(|o| o.map(|o| o.error_for_status()))
        && response.status() == status_code
    {
        Some(response.bytes_stream())
    } else {
        None
    }
}

fn http_reader(
    c2: Client,
    urls: Vec<String>,
    out_io: Sender<Bytes>,
    start: usize,
    end: usize,
) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let stall_timeout = Duration::from_secs(5);
        let mut v = start;
        let urls_len: usize = urls.len();
        let mut url_i = 0;
        let mut error_count = 0;
        let mut stream = start_stream(&c2, &urls[url_i], stall_timeout, v, end).await;
        url_i = (url_i + 1) % urls_len;
        loop {
            if v > end && end != 0 {
                return Ok(());
            }
            let next = if let Some(s) = stream.as_mut() {
                timeout(stall_timeout, s.next()).await
            } else {
                Ok(None)
            };
            let data;
            if let Ok(Some(Ok(b))) = next {
                data = b;
            } else {
                // error
                error_count += 1;
                // Do not retry the error for the initial handshake endless for the first bytes e.g. file header
                if error_count > 10 && v == 0 {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                stream = start_stream(&c2, &urls[url_i], Duration::from_secs(5), v, end).await;
                url_i = (url_i + 1) % urls_len;
                continue;
            }

            v += data.len();
            out_io.send(data).await?;
        }
    })
}

fn file_reader(
    path: String,
    out_io: Sender<Bytes>,
    start: usize,
    end: usize,
) -> JoinHandle<Result<()>> {
    let mut f = File::open(path).unwrap();
    let md = f.metadata().unwrap();
    let l = md.len();
    if end > l as usize {
        todo!()
    }
    tokio::task::spawn_blocking(move || -> Result<()> {
        let end = if end == 0 { l as usize - 1 } else { end };
        f.seek(SeekFrom::Start(start as u64))?;
        let mut pos = start;
        assert!(start <= end || end == 0, "{start} {end}");
        let byte_len = min(16 * 4096 * 4096, end - start);
        let mut b = VecDeque::with_capacity(32);
        // Now dynamically allocate the queue
        b.push_back(BytesMut::zeroed(byte_len).freeze());

        loop {
            // Try to reclaim buffer from dequeue or reallocate
            let mut buf = b
                .pop_front()
                .to_result("empty queue?")?
                .try_into_mut()
                .unwrap_or_else(|value| {
                    b.push_front(value);
                    BytesMut::zeroed(byte_len)
                });
            let max_read = if end == 0 {
                buf.len()
            } else {
                min(end + 1 - pos, buf.len())
            };
            if max_read == 0 {
                // End of Substream
                break;
            }
            f.read_exact(&mut buf[..max_read])?;
            let m: Bytes = buf.freeze();
            b.push_back(m.clone());
            pos += max_read;
            if let Err(_) = out_io.blocking_send(m) {
                // channel closed is the only error
                break;
            }
        }
        Ok(())
    })
}

pub trait RangeReaderFactory {
    fn new(&self, out_io: Sender<Bytes>, start: usize, end: usize) -> JoinHandle<Result<()>>;
}

#[derive(Clone)]
pub struct FileReaderFactory {
    pub path: String,
}

impl RangeReaderFactory for FileReaderFactory {
    fn new(&self, out_io: Sender<Bytes>, start: usize, end: usize) -> JoinHandle<Result<()>> {
        file_reader(self.path.clone(), out_io, start, end)
    }
}

#[derive(Clone)]
pub struct HttpReaderFactory {
    pub client: Client,
    pub urls: Vec<String>,
}

impl RangeReaderFactory for HttpReaderFactory {
    fn new(&self, out_io: Sender<Bytes>, start: usize, end: usize) -> JoinHandle<Result<()>> {
        http_reader(self.client.clone(), self.urls.clone(), out_io, start, end)
    }
}

// TODO Fixme refactor hashreader
fn fetch_and_verify_top_level<ReaderFactory>(
    reader: &ReaderFactory,
    layout: &XvdLayout,
    top_level_hash: &[u8; 32],
    top_level: &HashTreeLevel,
) -> Result<Vec<u8>>
where
    ReaderFactory: RangeReaderFactory,
{
    let (out_io, in_prov_valid) = mpsc::channel::<Bytes>(10);
    reader.new(
        out_io,
        (layout.hash_tree.start + top_level.page_range.start)
            .to_bytes()
            .0 as usize,
        (layout.hash_tree.start + top_level.page_range.end)
            .to_bytes()
            .0 as usize
            - 1,
    );
    let mut hash_reader = ChannelReader {
        in_prov_valid,
        remaining_b: None,
    };
    let mut l3_hashs = vec![0u8; 4096];
    hash_reader.read_full(&mut l3_hashs)?;
    let mut sha = sha2::Sha256::new();
    sha.update(&l3_hashs);
    if sha.finalize()[0..32] != *top_level_hash {
        Err(std::io::Error::other("Top Level Hash Table Mismatch"))?;
    }
    Ok(l3_hashs)
}

// TODO Fixme HashReader and reuse it here
fn fetch_and_verify_hash_level<ReaderFactory>(
    reader: &ReaderFactory,
    layout: &XvdLayout,
    upper_hashs: &[u8],
    lower_level: &HashTreeLevel,
) -> Result<Vec<u8>>
where
    ReaderFactory: RangeReaderFactory,
{
    let mut hash_reader = HashedReader::new(
        reader,
        &[0u8; 0],
        &layout,
        layout.hash_tree.start + lower_level.page_range.start,
        Some(lower_level.page_range.end - lower_level.page_range.start),
    )?;
    let mut lower_hashs = Vec::with_capacity(lower_level.num_pages().to_bytes().0 as usize);
    lower_hashs.resize(lower_hashs.capacity(), 0u8);
    hash_reader.read_full(&mut lower_hashs)?;
    Ok(lower_hashs)
}

struct RangeProgress {
    start: usize,
    cur: AtomicUsize,
}

struct RangeProgressManager {
    registry: std::sync::Mutex<Vec<Arc<RangeProgress>>>,
    ntfs_files: std::sync::Mutex<Arc<Vec<(String, u64, u64, u64, bool)>>>,
}

pub struct Package {
    pub xvd_header: XvdHeader,
    pub hashes: Arc<Vec<u8>>,
    pub package_full_name: String,
    pub xvc_info: XvcInfo,
    pub sfiles: Arc<Vec<(String, u64, u64, u64, bool)>>,
    pub region_headers: Vec<XvcRegionHeader>,
    pub region_specs: Vec<XvcRegionSpecifier>,
    pub region_flags: Vec<u32>,
    pub package_files: HashMap<String, String>,
    progress: Arc<RangeProgressManager>,
}

trait ToResult<T> {
    fn to_result(self, data: &str) -> Result<T>;
}

impl<T> ToResult<T> for Option<T> {
    fn to_result(self, data: &str) -> Result<T> {
        let v = self.map_or_else(|| Err(std::io::Error::other(data)), |v| Ok(v))?;
        Ok(v)
    }
}

pub enum ChunkSelector {
    Language(String),
    Tag(String),
    Chunk(XvcRegionId),
    Feature(String),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GdkFeature {
    pub id: String,
    #[serde(default)]
    pub hidden: bool,
    pub tags: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GdkRecipe {
    pub id: String,
    // comma separated list
    pub included_features: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GdkMetadata {
    pub install_features: Vec<GdkFeature>,
    pub install_recipes: Vec<GdkRecipe>,
}

impl Package {
    pub fn get_progress(&self, selectors: Vec<ChunkSelector>) -> Result<(usize, usize)> {
        let registry = self
            .progress
            .registry
            .lock()
            .map_err(|_| std::io::Error::other("ukn"))?;
        let file_map = self.build_file_map_for_selector(selectors)?;

        let mut cur = 0;
        let mut size = 0;
        for (r, _) in file_map {
            if r.flags.contains(XvcRegionFlags::ON_DEMAND) {
                continue;
            }

            let mmin = r.offset.to_bytes().0 as usize;
            let mmax = mmin + r.length.to_bytes().0 as usize;
            size += mmax - mmin;
            for reg in registry.deref() {
                let c = reg.cur.load(Ordering::SeqCst);
                let upper = min(c, mmax);
                let lower = max(reg.start, mmin);
                if lower < upper {
                    cur += upper - lower;
                }
            }
            if r.flags.contains(XvcRegionFlags::PREVIEW) {
                break;
            }
        }

        Ok((cur, size))
    }

    pub fn dump(&self) {
        println!("package_full_name: {}", self.package_full_name);
        println!(
            "version: {:?}.{:?}",
            self.xvd_header.package_version, self.xvd_header.pduid
        );
        println!("pduid: {}", self.xvd_header.pduid);
        println!("uduid: {}", self.xvd_header.uduid);
        println!("vduid: {}", self.xvd_header.vduid);
        println!("product_id: {}", self.xvd_header.product_id);
        println!("embedded_xvd_pduid: {}", self.xvd_header.embedded_xvd_pduid);

        for (n, v) in &self.package_files {
            println!("{}\n{}", n, v);
        }
        for (r, f) in self.region_headers.iter().zip(&self.region_flags) {
            let c = r.description.iter().take_while(|c| **c != 0).count();

            println!(
                "Region: {:x} {} {:?} {:x}",
                u32::from_le_bytes(r.region_id.to_le_bytes()),
                String::from_utf16(&r.description[0..c]).unwrap_or_else(|_| "<error>".to_owned()),
                r.flags,
                f
            );
            for s in self
                .region_specs
                .iter()
                .filter(|s| r.region_id == s.region_id)
            {
                let kl = s.key.iter().take_while(|c| **c != 0).count();
                let vl = s.value.iter().take_while(|c| **c != 0).count();
                println!(
                    " {} {}",
                    String::from_utf16(&s.key[..kl]).unwrap_or_else(|_| "<error>".to_owned()),
                    String::from_utf16(&s.value[..vl]).unwrap_or_else(|_| "<error>".to_owned()),
                );
            }
        }
    }

    pub async fn download<ReaderFactory>(
        &self,
        reader: ReaderFactory,
        file_name: String,
        destination: String,
        full_key: Option<[u8; 32]>,
    ) -> Result<()>
    where
        ReaderFactory: RangeReaderFactory + Send + 'static,
    {
        self.download_ext(reader, Some(destination), full_key, vec![], Some(file_name))
            .await
    }

    pub async fn download_all<ReaderFactory>(
        &self,
        reader: ReaderFactory,
        destination: String,
        full_key: Option<[u8; 32]>,
    ) -> Result<()>
    where
        ReaderFactory: RangeReaderFactory + Send + 'static + Clone,
    {
        let residients: Vec<_> = self
            .region_headers
            .iter()
            .take_while(|h| h.flags.contains(XvcRegionFlags::RESIDENT))
            .collect();
        let start = residients.first().unwrap().offset;
        let end = residients.last().unwrap().offset + residients.last().unwrap().length;
        let rclone = reader.clone();
        println!("RESIDENT {}, {}", start.to_bytes().0, end.to_bytes().0);
        let prog: Arc<RangeProgress> = {
            let mut registry = self
                .progress
                .registry
                .lock()
                .map_err(|_| std::io::Error::other("ukn"))?;
            let prog = Arc::new(RangeProgress {
                start: 0 as usize,
                cur: AtomicUsize::new(0 as usize),
            });
            registry.push(prog.clone());
            prog
        };

        let d2 = destination.clone();
        let layout = self.xvd_header.layout();
        let needs_fetch = self.sfiles.is_empty();
        let ft: JoinHandle<
            std::prelude::v1::Result<
                Vec<(String, u64, u64, u64, bool)>,
                Box<dyn std::error::Error + Send>,
            >,
        > = tokio::task::spawn_blocking(move || {
            fetch_residual_data(start, end, rclone, prog, d2, layout, needs_fetch)
        });

        let mut ft = Some(ft);

        if needs_fetch {
            let result = ft.take().unwrap().await?.unwrap();
            // *Arc::get_mut(&mut self.sfiles).unwrap() = result;
            let mut ntfs_files = self
                .progress
                .ntfs_files
                .lock()
                .map_err(|_| std::io::Error::other("ntfs_files"))?;
            *Arc::get_mut(&mut ntfs_files).unwrap() = result;
        }

        self.download_ext(reader, Some(destination), full_key, vec![], None)
            .await?;
        if let Some(ft) = ft.take() {
            _ = ft.await?;
        }
        Ok(())
        // let mut handles = Vec::new();
        // for (region, l) in &self.build_file_map() {
        //     if l.is_empty() {
        //         continue;
        //     }
        //     handles.push(self.download_ext(reader.clone(), Some(destination.clone()), full_key, vec![ChunkSelector::Chunk(region.region_id)], None));
        // }
        // // tokio::join!(handles);
        // for f in handles {
        //     f.await?;
        // }

        // Ok(())
    }

    fn build_file_map(
        &self,
    ) -> Result<Vec<(XvcRegionHeader, Vec<(String, Pages, u64, u64, bool)>)>> {
        let mut region_headers: &[XvcRegionHeader] = &self.region_headers;
        let mut region_offset = region_headers[0].offset;
        let mut file_map = Vec::new();
        let mut region_list = &mut file_map.push_mut((region_headers[0].clone(), Vec::new())).1;
        let mut st: Option<Arc<_>> = None;
        let csfiles = if self.sfiles.is_empty() {
            let ntfs_files = self.progress.ntfs_files.lock().unwrap();
            st = Some(ntfs_files.clone());
            &st.as_ref().unwrap()
        } else {
            &self.sfiles
        };
        if csfiles.is_empty() {
            Err(std::io::Error::other("legacy file requires NTFS fetch"))?;
        }
        for (i, (entry, bs, _, ps, e)) in csfiles.iter().enumerate() {
            while region_headers.len() > 1 && region_headers[1].first_segment_index as usize <= i {
                region_headers = &region_headers[1..];
                region_offset = region_headers[0].offset;
                region_list = &mut file_map.push_mut((region_headers[0].clone(), Vec::new())).1;
            }
            let o = region_offset;
            let ps = *ps;
            let bs = *bs;
            region_list.push((entry.to_string(), o, ps, bs, *e));
            region_offset += Pages(ps as u32);
        }
        drop(st);
        Ok(file_map)
    }

    fn build_file_map_for_selector(
        &self,
        selectors: Vec<ChunkSelector>,
    ) -> Result<Vec<(XvcRegionHeader, Vec<(String, Pages, u64, u64, bool)>)>> {
        if selectors.is_empty() {
            return self.build_file_map();
        }
        let metadata = if let Some(Ok(metadata)) = self
            .package_files
            .get("Metadata.json")
            .map(|metadata| serde_json::from_str::<GdkMetadata>(metadata.as_str()))
        {
            metadata
        } else {
            GdkMetadata {
                install_features: vec![],
                install_recipes: vec![],
            }
        };

        let mut extra_tags = Vec::new();
        for selector in selectors {
            if let ChunkSelector::Feature(feature) = selector {
                if let Some(r) = metadata.install_features.iter().find(|f| f.id == feature) {
                    for tag in r.tags.split(";") {
                        extra_tags.push(ChunkSelector::Tag(tag.to_owned()));
                    }
                }
            } else {
                extra_tags.push(selector);
            }
        }
        let mut file_map = Vec::new();
        for (region, v) in self.build_file_map()? {
            for selector in &extra_tags {
                if match selector {
                    ChunkSelector::Chunk(xvc_region_id) => region.region_id == *xvc_region_id,
                    _ => {
                        let (key, value) = match selector {
                            ChunkSelector::Language(v) => ("Languages", v.as_str()),
                            ChunkSelector::Tag(v) => ("Tags", v.as_str()),
                            _ => ("", ""),
                        };
                        let mut m = false;
                        if !key.is_empty() {
                            for s in self
                                .region_specs
                                .iter()
                                .filter(|s| region.region_id == s.region_id)
                            {
                                let kl = s.key.iter().take_while(|c| **c != 0).count();
                                let vl = s.value.iter().take_while(|c| **c != 0).count();
                                let value_src = String::from_utf16(&s.value[..vl])
                                    .unwrap_or_else(|_| "<error>".to_owned());
                                if key
                                    == String::from_utf16(&s.key[..kl])
                                        .unwrap_or_else(|_| "<error>".to_owned())
                                {
                                    for vs in value_src.split(";") {
                                        if vs.split("#").all(|v| v == value) {
                                            m = true;
                                            break;
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        m
                    }
                } {
                    file_map.push((region, v));
                    break;
                }
            }
        }

        Ok(file_map)
    }

    pub async fn download_ext<ReaderFactory>(
        &self,
        reader: ReaderFactory,
        destination: Option<String>,
        full_key: Option<[u8; 32]>,
        selectors: Vec<ChunkSelector>,
        file_name: Option<String>,
    ) -> Result<()>
    where
        ReaderFactory: RangeReaderFactory + Send + 'static,
    {
        let hashes = self.hashes.clone();
        let layout = self.xvd_header.layout();
        let header = self.xvd_header.clone();
        let mut file_map = self.build_file_map_for_selector(selectors)?;
        file_name.map(|file_name| {
            file_map = file_map
                .iter()
                .filter_map(|(r, l)| {
                    for entry in l {
                        if entry.0 == file_name {
                            return Some((r.clone(), vec![(*entry).clone()]));
                        }
                    }
                    return None;
                })
                .collect()
        });
        file_map = file_map
            .iter()
            .filter(|(_, l)| !l.is_empty())
            .cloned()
            .collect();
        if file_map.first().is_none_or(|(_, l)| l.is_empty()) {
            Err(std::io::Error::other("Filter not found"))?;
        }
        let offset = Pages(file_map.first().unwrap().0.offset.0 as u32);
        let length = Pages(
            (file_map.last().unwrap().1.last().unwrap().1.0 as u64
                + file_map.last().unwrap().1.last().unwrap().2) as u32,
        ) - offset;

        let prog = {
            let mut registry = self
                .progress
                .registry
                .lock()
                .map_err(|_| std::io::Error::other("ukn"))?;
            let prog = Arc::new(RangeProgress {
                start: offset.to_bytes().0 as usize,
                cur: AtomicUsize::new(offset.to_bytes().0 as usize),
            });
            registry.push(prog.clone());
            prog
        };

        let _ = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut hr = HashedReader::new(&reader, &hashes, &layout, offset, Some(length))?;
            let byte_len = 1 * 4 * 1024;
            let mut buf = bytes::BytesMut::with_capacity(byte_len);
            buf.resize(byte_len, 0);
            for (region, files) in file_map {
                let mut decryption = if region.key_id.is_encrypted() {
                    full_key.map(|full_key| DecryptionsRuntime::new(&header, &region, full_key))
                } else {
                    None
                };
                hr.encypted = region.key_id.is_encrypted();
                for (entry, o, ps, bs, e) in files {
                    hr.assert_position(o.to_bytes().0 as usize);
                    let mut fout = if destination.is_some() {
                        let file_name = PathBuf::from(destination.as_ref().unwrap())
                            .join(entry.replace("\\", "/"));
                        std::fs::create_dir_all(file_name.parent().to_result("no parent")?)?;
                        Some(File::create(file_name)?)
                    } else {
                        None
                    };
                    if e {
                        if hr.decryption.is_some() {
                            decryption = hr.decryption.take();
                        }
                    } else {
                        if decryption.is_some() {
                            hr.decryption = decryption.take();
                        }
                    }
                    let mut written = 0;
                    while written < ps {
                        let bytes_to_copy = min(buf.len(), ((ps - written) * 4096) as usize);
                        hr.read_full(&mut buf[..bytes_to_copy])?;
                        prog.cur.fetch_add(bytes_to_copy, Ordering::SeqCst);
                        if fout.is_some() {
                            fout.as_mut().unwrap().write_all(&buf[..bytes_to_copy])?;
                        }
                        written += (bytes_to_copy / 4096) as u64;
                    }
                    if fout.is_some() {
                        if !region.key_id.is_encrypted() || full_key.is_some() && !e {
                            fout.as_mut().unwrap().set_len(bs)?;
                        }
                        fout.as_mut().unwrap().sync_all()?;
                    }
                }
            }
            Ok(())
        })
        .await?;
        Ok(())
    }

    pub async fn download_region<ReaderFactory>(
        &self,
        reader: ReaderFactory,
        destination: String,
        full_key: Option<[u8; 32]>,
        region_id: XvcRegionId,
    ) -> Result<()>
    where
        ReaderFactory: RangeReaderFactory + Send + 'static,
    {
        self.download_ext(
            reader,
            Some(destination),
            full_key,
            vec![ChunkSelector::Chunk(region_id)],
            None,
        )
        .await
    }

    pub async fn check_all<ReaderFactory>(&self, reader: ReaderFactory) -> Result<()>
    where
        ReaderFactory: RangeReaderFactory + Send + 'static + Clone,
    {
        // self.download_ext(reader, None, None, vec![], None).await
        let mut handles = Vec::new();
        for (region, l) in &self.build_file_map()? {
            if l.is_empty() || region.flags.contains(XvcRegionFlags::ON_DEMAND) {
                continue;
            }
            handles.push(self.download_ext(
                reader.clone(),
                None,
                None,
                vec![ChunkSelector::Chunk(region.region_id)],
                None,
            ));
            if region.flags.contains(XvcRegionFlags::PREVIEW) {
                break;
            }
        }
        // tokio::join!(handles);
        for f in handles {
            f.await?;
        }

        Ok(())
    }
}

fn fetch_residual_data<ReaderFactory>(
    start: Pages,
    end: Pages,
    rclone: ReaderFactory,
    prog: Arc<RangeProgress>,
    d2: String,
    layout: XvdLayout,
    needs_fetch: bool,
) -> std::prelude::v1::Result<Vec<(String, u64, u64, u64, bool)>, Box<dyn std::error::Error + Send>>
where
    ReaderFactory: RangeReaderFactory + Send + 'static + Clone,
{
    let byte_len = 1 * 4 * 1024;
    let mut buf = bytes::BytesMut::with_capacity(byte_len);
    buf.resize(byte_len, 0);
    let (out_io, in_prov_valid) = mpsc::channel::<Bytes>(10);
    rclone.new(
        out_io,
        start.to_bytes().0 as usize,
        (end.to_bytes().0 - 1) as usize,
    );
    let mut reader = ChannelReader {
        in_prov_valid: in_prov_valid,
        remaining_b: None,
    };
    let mut fout = {
        let file_name = PathBuf::from(&d2).join(".xodus-streaming.msixvc");
        std::fs::create_dir_all(file_name.parent().to_result("no parent").unwrap()).unwrap();
        File::create(file_name).unwrap()
    };
    let mut written = 0;
    while written < end.0 {
        let bytes_to_copy = min(buf.len(), ((end.0 - written) * 4096) as usize);
        reader.read_full(&mut buf[..bytes_to_copy]).unwrap();
        prog.cur.fetch_add(bytes_to_copy, Ordering::SeqCst);
        fout.write_all(&buf[..bytes_to_copy]).unwrap();
        written += (bytes_to_copy / 4096) as u32;
    }
    fout.sync_all().unwrap();

    if !needs_fetch {
        return Ok(Vec::new());
    }
    drop(fout);

    let file_name = PathBuf::from(&d2).join(".xodus-streaming.msixvc");

    let fin = File::open(file_name).unwrap();

    let drive_data_offset = layout.drive_data.start.to_bytes().0;
    let drive_plain_len = written as u64 * 4096 - drive_data_offset;

    let drive = SyncSubstream::new(fin, drive_data_offset, drive_plain_len);

    let gp = gpt::GptConfig::new()
        .writable(false)
        .logical_block_size(gpt::disk::LogicalBlockSize::Lb4096)
        .open_from_device(drive)
        .unwrap();

    let (_, part) = gp
        .partitions()
        .iter()
        .find(|(_, part)| part.is_used())
        .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "no used GPT partition found"))
        .unwrap();

    let part_start = part.bytes_start(*gp.logical_block_size()).unwrap();

    let bridge = gp.take_device().into_inner();
    let partition_offset = drive_data_offset + part_start;
    let partition_plain_len = written as u64 * 4096 - partition_offset;

    let mut fs = SyncSubstream::new(bridge, partition_offset, partition_plain_len);

    let reports = collect_ntfs_stream_layouts(&mut fs).unwrap();
    let mut files = Vec::<(String, u64, u64, u64, bool)>::new();

    for report in reports {
        if report.path.starts_with('$') || report.path.contains(':') {
            continue;
        }
        if report.resident_data || report.data_runs.len() != 1 {
            continue;
        }

        let Some(data_run) = report.data_runs.first() else {
            continue;
        };
        let Some(start) = data_run.start else {
            continue;
        };

        files.push((
            report.path.replace("/", "\\"),
            report.value_length,
            (partition_offset + start) / 4096,
            report.value_length.div_ceil(4096),
            report.path.to_ascii_lowercase().ends_with(".exe"),
        ));
    }

    files.sort_by_key(|(_, _, start, _, _)| *start);

    Ok(files)
}

pub async fn stream_fast<ReaderFactory>(reader: ReaderFactory) -> Result<Package>
where
    ReaderFactory: RangeReaderFactory + Send + 'static,
{
    let (out_io, in_prov_valid) = mpsc::channel::<Bytes>(100);
    reader.new(out_io, 0, 4096);
    let mut header_reader = ChannelReader {
        in_prov_valid,
        remaining_b: None,
    };
    let r = tokio::task::spawn_blocking(move || {
        (|| -> Result<Package> {
            let mut xvd_header_buf = XvdHeader::buffer();
            header_reader.read_full(&mut xvd_header_buf)?;
            let xvd_header = XvdHeader::try_from_array(&xvd_header_buf)?;
            let layout = xvd_header.layout();
            let target_offset = layout.user_data.start.to_bytes().0 as usize;
            let target_end = target_offset + layout.user_data.len.0 as usize;

            let top_level = layout.hash_tree_layout.level3;
            let second_level = layout.hash_tree_layout.level2;
            let third_level = layout.hash_tree_layout.level1;

            let l1_hashs = Arc::new({
                if top_level.is_top() {
                    let l3_hashs = fetch_and_verify_top_level(
                        &reader,
                        &layout,
                        &xvd_header.top_hash_block_hash,
                        &top_level,
                    )?;
                    let l2_hashs =
                        fetch_and_verify_hash_level(&reader, &layout, &l3_hashs, &second_level)?;
                    fetch_and_verify_hash_level(&reader, &layout, &l2_hashs, &third_level)?
                } else if second_level.is_top() {
                    let l2_hashs = fetch_and_verify_top_level(
                        &reader,
                        &layout,
                        &xvd_header.top_hash_block_hash,
                        &second_level,
                    )?;
                    fetch_and_verify_hash_level(&reader, &layout, &l2_hashs, &third_level)?
                } else if third_level.is_top() {
                    fetch_and_verify_top_level(
                        &reader,
                        &layout,
                        &xvd_header.top_hash_block_hash,
                        &third_level,
                    )?
                } else {
                    panic!("No way unsupported");
                }
            });

            let mut hr = HashedReader::new(
                &reader,
                &l1_hashs,
                &layout,
                Pages(target_offset.div(4096) as u32),
                Some(Pages(target_end.div_ceil(4096) as u32)),
            )?;

            let mut xvc_info_reader = HashedReader::new(
                &reader,
                &l1_hashs,
                &layout,
                layout.xvc_info.start,
                Some(layout.xvc_info.len.to_page_count()),
            )?;

            let mut buf = XvdUserDataHeader::buffer();
            hr.read_full(&mut buf)?;
            let user_data_header = XvdUserDataHeader::from_array(&buf);
            if user_data_header.t != 0 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "error",
                ))?;
            }
            let mut sfiles = Vec::new();
            let mut package_files = HashMap::<String, String>::new();
            let package_full_name = {
                hr.read_full_discard(user_data_header.length as usize - XvdUserDataHeader::SIZE)?;
                let mut buf = XvdUserDataPackageFilesHeader::buffer();
                hr.read_full(&mut buf)?;
                let user_data_package_files_header =
                    XvdUserDataPackageFilesHeader::from_array(&buf);
                let package_full_name = String::from_utf16(
                    &user_data_package_files_header.package_full_name[0
                        ..user_data_package_files_header
                            .package_full_name
                            .iter()
                            .enumerate()
                            .find_map(|(i, c)| if *c == 0 { Some(i) } else { None })
                            .unwrap_or(0)],
                )?;
                let mut buf = XvdUserDataPackageFileEntry::buffer();
                let mut files = Vec::new();
                for _ in 0..user_data_package_files_header.file_count {
                    hr.read_full(&mut buf)?;
                    let user_data_package_file_entry =
                        XvdUserDataPackageFileEntry::from_array(&buf);
                    let o = user_data_package_file_entry.offset;
                    let s: u32 = user_data_package_file_entry.size;
                    let fullname = user_data_package_file_entry.file_path;
                    let end = fullname
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(fullname.len());
                    let pfull_name: String = String::from_utf16(&fullname[..end])?;
                    files.push((pfull_name, o, s));
                }
                for (file, o, s) in files {
                    let data_offset =
                        layout.user_data.start.to_bytes().0 as usize + XvdUserDataHeader::SIZE;
                    hr.assert_position(data_offset + o as usize);
                    if file.ends_with("SegmentMetadata.bin") {
                        let segment_header = {
                            let mut buf = XvdSegmentMetadataHeader::buffer();
                            hr.read_full(&mut buf)?;
                            XvdSegmentMetadataHeader::try_from_array(&buf)?
                        };

                        let mut segments =
                            Vec::with_capacity(segment_header.segment_count as usize);
                        let mut buf = XvdSegmentMetadataSegment::buffer();
                        for _ in 0..segment_header.segment_count {
                            hr.read_full(&mut buf)?;
                            let segment = XvdSegmentMetadataSegment::from_array(&buf);
                            segments.push(segment);
                        }

                        let mut page_offset = 0;

                        for segment in segments {
                            let s = segment.path_length;
                            let mut buf = vec![0u16, 0];
                            buf.resize(s as usize, 0);
                            hr.read_full(buf.as_mut_bytes())?;
                            // null u16, actually pretty useless waste of space
                            hr.read_full_discard(2)?;
                            let file_name: String = String::from_utf16(buf.as_slice())?;
                            let page_length = if segment.filesize == 0 {
                                1
                            } else {
                                segment.filesize.div_ceil(PAGE_SIZE as u64)
                            };
                            sfiles.push((
                                file_name,
                                segment.filesize,
                                page_offset,
                                page_length,
                                segment.flags.contains(
                                    XvdSegmentMetadataSegmentFlags::KEEP_ENCRYPTED_ON_DISK,
                                ),
                            ));
                            page_offset += page_length;
                        }
                    } else if file.ends_with(".config") || file.ends_with(".json") {
                        let mut data = Vec::with_capacity(s as usize);
                        data.resize(data.capacity(), 0);
                        hr.read_full(&mut data)?;
                        package_files.insert(file, String::from_utf8(data)?);
                    } else {
                        hr.read_full_discard(s as usize)?;
                    }
                    hr.assert_position(data_offset + (o + s) as usize);
                }
                package_full_name
            };

            if layout.xvc_info.len.0 == 0 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "error",
                ))?;
            }
            let (xvc_info, region_headers, region_specs, region_flags) = {
                let xvc_info = {
                    let mut buf = XvcInfo::buffer();
                    xvc_info_reader.read_full(&mut buf)?;
                    XvcInfo::from_array(&buf)
                };
                let region_count = xvc_info.region_count;
                let mut region_headers: Vec<XvcRegionHeader> =
                    Vec::with_capacity(region_count as usize);
                let mut region_specs: Vec<XvcRegionSpecifier> =
                    Vec::with_capacity(xvc_info.region_specifier_count as usize);
                let mut region_flags: Vec<u32> = Vec::with_capacity(region_count as usize);
                if xvc_info.version >= 1 {
                    let mut buf = XvcRegionHeader::buffer();
                    for _ in 0..region_count {
                        xvc_info_reader.read_full(&mut buf)?;
                        let region_header = XvcRegionHeader::try_from_array(&buf)?;
                        region_headers.push(region_header);
                    }
                    xvc_info_reader
                        .read_full_discard((xvc_info.update_segment_count * 12) as usize)?;
                    let mut buf = XvcRegionSpecifier::buffer();
                    for _ in 0..xvc_info.region_specifier_count {
                        xvc_info_reader.read_full(&mut buf)?;
                        let region_spec = XvcRegionSpecifier::from_array(&buf);
                        region_specs.push(region_spec);
                    }
                    if layout.mutable_data.len.0 > 0 {
                        let mut buf = [0u8; 1];
                        for _ in 0..region_count {
                            xvc_info_reader.read_full(&mut buf)?;
                            region_flags.push(buf[0] as u32);
                        }
                    }
                }
                (xvc_info, region_headers, region_specs, region_flags)
            };
            Ok(Package {
                xvd_header,
                hashes: l1_hashs,
                package_full_name,
                sfiles: Arc::new(sfiles),
                xvc_info,
                region_headers,
                region_specs,
                region_flags,
                package_files,
                progress: Arc::new(RangeProgressManager {
                    registry: std::sync::Mutex::new(Vec::new()),
                    ntfs_files: std::sync::Mutex::new(Arc::new(Vec::new())),
                }),
            })
        })()
    })
    .await?;
    r
}

#[tokio::test]
async fn test_read_fast2() -> Result<()> {
    let c = reqwest::Client::new();
    let url1 = "http://assets1.xboxlive.com/10/90cabc1f-237a-477d-8c9d-38a76810a793/7792d9ce-355a-493c-afbd-768f4a77c3b0/1.26.6201.0.805550f5-bc84-493d-8f34-c57cadd9eccf/Microsoft.MinecraftUWP_1.26.6201.0_x64__8wekyb3d8bbwe.msixvc";
    let url2 = "http://assets2.xboxlive.com/10/90cabc1f-237a-477d-8c9d-38a76810a793/7792d9ce-355a-493c-afbd-768f4a77c3b0/1.26.6201.0.805550f5-bc84-493d-8f34-c57cadd9eccf/Microsoft.MinecraftUWP_1.26.6201.0_x64__8wekyb3d8bbwe.msixvc";

    stream_fast(HttpReaderFactory {
        client: c,
        urls: vec![url1.to_owned(), url2.to_owned()],
    })
    .await?
    .dump();
    Ok(())
}

#[tokio::test]
#[ignore = "needs local file"]
async fn test_read_fast3() -> Result<()> {
    stream_fast(FileReaderFactory {
        path: "StarTrucker.msixvc".to_owned(),
    })
    .await?
    .dump();
    Ok(())
}

fn read_full(
    in_prov_valid: &mut Receiver<Bytes>,
    data: &mut [u8],
    mut remaining_b: Option<Bytes>,
) -> Result<Bytes> {
    let mut offset = 0;
    while let Some(mut b) = remaining_b.take().or_else(|| in_prov_valid.blocking_recv()) {
        let m = min(offset + b.len(), data.len());
        data[offset..m].copy_from_slice(&b.split_to(m - offset));
        offset = m;
        if m == data.len() {
            return Ok(b);
        }
    }
    Err(std::io::Error::other("Early EOF"))?;
    unreachable!();
}

struct ChannelReader {
    in_prov_valid: Receiver<Bytes>,
    remaining_b: Option<Bytes>,
}

impl ChannelReader {
    fn read_full(&mut self, b: &mut [u8]) -> Result<()> {
        self.remaining_b = Some(read_full(
            &mut self.in_prov_valid,
            b,
            self.remaining_b.take(),
        )?);
        Ok(())
    }
}

struct DecryptionsRuntime {
    tweak: TweakGenerator,
    tweak_cipher: Aes128Enc,
    data_cipher: Aes128Dec,
}

impl DecryptionsRuntime {
    pub fn new(header: &XvdHeader, region_header: &XvcRegionHeader, full_key: [u8; 32]) -> Self {
        let mut tweak_key = [0u8; 16];
        let mut data_key = [0u8; 16];
        tweak_key.copy_from_slice(&full_key[..16]);
        data_key.copy_from_slice(&full_key[16..]);
        Self {
            tweak: TweakGenerator::new(region_header.region_id, header.vduid),
            tweak_cipher: Aes128Enc::new((&tweak_key).into()),
            data_cipher: Aes128Dec::new((&data_key).into()),
        }
    }

    pub fn decrypt(&self, page: &mut [u8; 4096], data_unit: u32) {
        let tweak = self.tweak.with_data_unit(data_unit);
        decrypt_page_xts(page, tweak, &self.tweak_cipher, &self.data_cipher);
    }
}

// fn write<T: Write>(x: &[u8]) {

// }

// fn write<T: ~Write>(x: &[u8]) {

// }

/*
TODO
- RepairReaderFactory e.g. reader for remote file
  - to e.g. fix local msixvc and installation
- A ReaderFactory that reconstruct l0 hashs based on filesystem to fix installation
  - Maybe needs the remote url for file layout
  - Maybe needs a local cached xodus streaming of residient regions
- A ReaderFactory that reads l0 hashs directly from cache
  - Needs a local cached xodus streaming of residient regions
- A way to e.g. compare and update local files missing / problem copying file data that needs no change seems to be useless


- Add multiple input streams
- Option to not read data if not corrupted (load_data_if_missmatch?)
- Option to call the writer here especially for the hashs themself
 */

struct HashedReader<'t> {
    buffer: [u8; 4096],
    buffered_len: usize,
    data_reader: ChannelReader,
    hash_reader: StaticHashVerifyReader<'t>,
    stream_pos: usize,
    decryption: Option<DecryptionsRuntime>,
    encypted: bool,
}

impl<'t> HashedReader<'t> {
    fn new<ReaderFactory>(
        reader: &ReaderFactory,
        l1_hashs: &'t [u8],
        layout: &XvdLayout,
        data_start: Pages,
        data_length: Option<Pages>,
    ) -> Result<Self>
    where
        ReaderFactory: RangeReaderFactory,
    {
        let data_reader = {
            let (out_io, in_prov_valid) = mpsc::channel::<Bytes>(20);
            reader.new(
                out_io,
                data_start.to_bytes().0 as usize,
                data_length.map_or(0, |v| (data_start + v).to_bytes().0 as usize - 1),
            );
            ChannelReader {
                in_prov_valid: in_prov_valid,
                remaining_b: None,
            }
        };
        let (hash_region_start, hash_level) = if data_start >= layout.user_data.start
        /*layout.hash_tree_layout.level0.page_range.contains(&data_start)*/
        {
            (layout.user_data.start, &layout.hash_tree_layout.level0)
        } else if data_start >= layout.hash_tree.start
            && data_start <= layout.hash_tree.start + layout.hash_tree.len.to_page_count()
        {
            let ho = data_start - layout.hash_tree.start;
            if layout.hash_tree_layout.level0.page_range.contains(&ho) {
                (
                    layout.hash_tree.start + layout.hash_tree_layout.level0.page_range.start,
                    &layout.hash_tree_layout.level1,
                )
            } else if layout.hash_tree_layout.level1.page_range.contains(&ho) {
                (
                    layout.hash_tree.start + layout.hash_tree_layout.level1.page_range.start,
                    &layout.hash_tree_layout.level2,
                )
            } else if layout.hash_tree_layout.level2.page_range.contains(&ho) {
                (
                    layout.hash_tree.start + layout.hash_tree_layout.level2.page_range.start,
                    &layout.hash_tree_layout.level3,
                )
            } else if layout.hash_tree_layout.level3.page_range.contains(&ho) {
                unimplemented!()
                // (layout.hash_tree.start + layout.hash_tree_layout.level3.page_range.start, &layout.hash_tree_layout.level4)
            } else {
                todo!()
            }
        } else {
            todo!()
        };
        // page offset relative to hashed region of l0
        let hash_region_loc = data_start - hash_region_start;
        // page offset relative to hashed region of l0
        let hash_region_loc_pages = hash_region_loc.0 as usize;
        // page offset in l0 hash level
        let hash_pages = hash_region_loc_pages.div(HASH_ENTRIES_IN_PAGE);
        // hash index of l0 hash level
        let hash_pages_index = hash_region_loc_pages % HASH_ENTRIES_IN_PAGE;
        // page offset in l1 hash level
        let hash_pages_l1 = hash_pages.div(HASH_ENTRIES_IN_PAGE);
        // hash index of l1 hash level
        let hash_pages_l1_index = hash_pages % HASH_ENTRIES_IN_PAGE;
        let hash_bytes_start =
            (layout.hash_tree.start + hash_level.page_range.start + Pages(hash_pages as u32))
                .to_bytes()
                .0 as usize;
        let hash_reader = {
            let (hash_io, in_hash) = mpsc::channel::<Bytes>(10);
            reader.new(
                hash_io,
                hash_bytes_start,
                data_length.map_or(0, |v| {
                    hash_bytes_start /* Do not multiply byte offset */ + ((v.0 as usize).div_ceil(HASH_ENTRIES_IN_PAGE) + 1/* Why + 1? */) * 4096 - 1
                }),
            );
            ChannelReader {
                in_prov_valid: in_hash,
                remaining_b: None,
            }
        };
        let mut reader = Self {
            buffer: [0u8; 4096],
            buffered_len: 0,
            data_reader,
            hash_reader: StaticHashVerifyReader {
                hash_offset: hash_pages_index,
                hash_reader: hash_reader,
                hash_buffer: [0u8; 4096],
                l1_hashs: &l1_hashs[4096 * hash_pages_l1..],
                l1_hash_offset: hash_pages_l1_index,
            },
            stream_pos: data_start.to_bytes().0 as usize,
            decryption: None,
            encypted: true,
        };
        reader.hash_reader.fetch_next_l0_hash()?;

        Ok(reader)
    }

    fn read_full(&mut self, b: &mut [u8]) -> Result<()> {
        // we need to read ahead here by 4096 bytes
        let max_len = b.len();
        let buffered_len = self.buffered_len;
        let buffered_end = min(max_len, buffered_len);
        if buffered_end > 0 {
            b[0..buffered_end].copy_from_slice(
                &self.buffer[4096 - buffered_len..4096 - buffered_len + buffered_end],
            );
            self.buffered_len -= buffered_end;
        }
        if buffered_end < max_len {
            self.data_reader.read_full(&mut b[buffered_end..max_len])?;
            // buffer to 4096 blocks
            let d_l = max_len - buffered_end;
            let hash_cnt = d_l.div_ceil(4096);
            self.buffered_len = (4096 - (d_l % 4096)) % 4096;
            self.data_reader
                .read_full(&mut self.buffer[4096 - self.buffered_len..4096])?;

            for i in 0..hash_cnt {
                let c = self.hash_reader.next_entry()?;
                // verify
                let mut sha = sha2::Sha256::new();
                if i + 1 < hash_cnt {
                    let sl = &mut b[buffered_end + i * 4096..buffered_end + (i + 1) * 4096];
                    sha.update(&sl);
                    self.decryption.as_mut().map(|d| {
                        let mut page = [0u8; 4096];
                        page.copy_from_slice(&sl);
                        d.decrypt(&mut page, c.unit);
                        sl.copy_from_slice(&page);
                    });
                } else {
                    assert!(
                        ((max_len - (buffered_end + i * 4096) + self.buffered_len) == 4096),
                        "BUG! we need a 4096 block"
                    );
                    let l = &mut b[buffered_end + i * 4096..max_len];
                    let r = &mut self.buffer[4096 - self.buffered_len..4096];
                    sha.update(&l);
                    sha.update(&r);
                    self.decryption.as_mut().map(|d| {
                        let mut page = [0u8; 4096];
                        page[..l.len()].copy_from_slice(&l);
                        page[l.len()..].copy_from_slice(&r);
                        d.decrypt(&mut page, c.unit);
                        l.copy_from_slice(&page[..l.len()]);
                        r.copy_from_slice(&page[l.len()..]);
                    });
                }
                let h = sha.finalize();
                if h[0..20] != c.block_hash
                    || !self.encypted && u32::from_le_bytes(h[20..24].try_into()?) != c.unit
                {
                    Err(std::io::Error::other(format!(
                        "SHA Mismatch at {}",
                        self.stream_pos
                    )))?;
                }
            }
        }
        self.stream_pos += b.len();
        Ok(())
    }
    fn read_full_discard(&mut self, l: usize) -> Result<()> {
        let mut discard_buf = [0u8; 4096 * 8];
        let bz = discard_buf.len();
        let end = l.div(bz);
        for _ in 0..end {
            self.read_full(&mut discard_buf)?;
        }
        self.read_full(&mut discard_buf[0..l % bz])
    }
    fn assert_position(&self, pos: usize) {
        assert!(self.stream_pos == pos, "{} vs {}", self.stream_pos, pos);
    }
}

mod hash2 {
    use crate::streaming2::{ChannelReader, Result};
    use msixvc::models::xvd::{HASH_ENTRIES_IN_PAGE, HASH_ENTRY_LENGTH};
    use sha2::Digest;

    trait HashSource {
        fn next(&mut self) -> Result<&[u8]>;
    }

    struct StaticHashSource<'t> {
        hashs: &'t [u8],
        offset: usize,
    }

    impl<'t> HashSource for StaticHashSource<'t> {
        fn next(&mut self) -> Result<&[u8]> {
            if self.offset >= HASH_ENTRIES_IN_PAGE {
                self.offset = 0;
                self.hashs = &self.hashs[4096..];
            }
            Ok({
                let item = &self.hashs
                    [self.offset * HASH_ENTRY_LENGTH..(self.offset + 1) * HASH_ENTRY_LENGTH];
                self.offset += 1;
                item
            })
        }
    }

    struct StreamHashSource<T: HashSource> {
        upper_hash_reader: T,
        hash_reader: ChannelReader,
        hash_buffer: [u8; 4096],
        hash_offset: usize,
    }

    impl<T: HashSource> StreamHashSource<T> {
        fn fetch_next_hash_block(&mut self) -> Result<()> {
            self.hash_reader.read_full(&mut self.hash_buffer)?;
            let c = self.upper_hash_reader.next()?;
            let mut sha = sha2::Sha256::new();
            sha.update(&self.hash_buffer);
            let h = sha.finalize();
            if h[0..c.len()] != *c {
                Err(std::io::Error::other(format!(
                    "SHA Mismatch HT! at expect follow up warnings"
                )))?;
            }
            Ok(())
        }
    }

    impl<T: HashSource> HashSource for StreamHashSource<T> {
        fn next(&mut self) -> Result<&[u8]> {
            Ok(if self.hash_offset < HASH_ENTRIES_IN_PAGE {
                let item = &self.hash_buffer[self.hash_offset * HASH_ENTRY_LENGTH
                    ..(self.hash_offset + 1) * HASH_ENTRY_LENGTH];
                self.hash_offset += 1;
                item
            } else {
                self.fetch_next_hash_block()?;
                let item = &self.hash_buffer[0..HASH_ENTRY_LENGTH];
                self.hash_offset = 1;
                item
            })
        }
    }

    fn test_hashsource() {
        let buf = [0u8; 0];
        let mut h = StaticHashSource {
            hashs: &buf,
            offset: 0,
        };
        let hs: &mut dyn HashSource = &mut h;
        let entry = hs.next().unwrap();
        entry.last().unwrap();
        hs.next().unwrap();
    }
}

trait HashSource {
    fn next(&mut self) -> Result<()>;
    fn get_entry(&self) -> &[u8];
    fn get_unit(&self) -> u32;
}

struct StaticHashSource<'t> {
    l1_hashs: &'t [u8],
    l1_hash_offset: usize,
}

impl<'t> HashSource for StaticHashSource<'t> {
    fn next(&mut self) -> Result<()> {
        // check this hash
        if self.l1_hash_offset >= HASH_ENTRIES_IN_PAGE {
            self.l1_hash_offset = 0;
            self.l1_hashs = &self.l1_hashs[4096..];
        } else {
            self.l1_hash_offset += 1;
        }
        Ok(())
    }

    fn get_entry(&self) -> &[u8] {
        // TODO remove dataunit?
        &self.l1_hashs
            [self.l1_hash_offset * HASH_ENTRY_LENGTH..(self.l1_hash_offset + 1) * HASH_ENTRY_LENGTH]
    }

    fn get_unit(&self) -> u32 {
        let c = XvdHashEntry::from_slice({
            &self.l1_hashs[self.l1_hash_offset * HASH_ENTRY_LENGTH
                ..(self.l1_hash_offset + 1) * HASH_ENTRY_LENGTH]
        });
        c.unit
    }
}

struct StreamHashSource<T: HashSource> {
    upper_hash_reader: T,
    hash_reader: ChannelReader,
    hash_buffer: [u8; 4096],
    hash_offset: usize,
}

impl<T: HashSource + Sized> HashSource for StreamHashSource<T> {
    fn next(&mut self) -> Result<()> {
        self.hash_reader.read_full(&mut self.hash_buffer)?;
        self.upper_hash_reader.next()?;
        let mut sha = sha2::Sha256::new();
        sha.update(&self.hash_buffer);
        let h = sha.finalize();
        let he = self.upper_hash_reader.get_entry();
        if h[0..he.len()] != *he {
            Err(std::io::Error::other(format!(
                "SHA Mismatch HT! at expect follow up warnings"
            )))?;
        }
        Ok(())
    }

    fn get_entry(&self) -> &[u8] {
        todo!()
    }

    fn get_unit(&self) -> u32 {
        XvdHashEntry::from_slice(if self.hash_offset < HASH_ENTRIES_IN_PAGE {
            let item = &self.hash_buffer
                [self.hash_offset * HASH_ENTRY_LENGTH..(self.hash_offset + 1) * HASH_ENTRY_LENGTH];
            // self.hash_offset += 1;
            item
        } else {
            // self.fetch_next_l0_hash()?;
            let item = &self.hash_buffer[0..HASH_ENTRY_LENGTH];
            // self.hash_offset = 1;
            item
        })
        .unit
    }
}

fn test_hashsource() {
    let buf = [0u8; 0];
    let mut h = StaticHashSource {
        l1_hashs: &buf,
        l1_hash_offset: 0,
    };
    let hs: &mut dyn HashSource = &mut h;
    hs.next().unwrap();
    let entry = hs.get_entry();
    hs.next().unwrap();
}

struct StaticHashVerifyReader<'t> {
    hash_reader: ChannelReader,
    l1_hashs: &'t [u8],
    l1_hash_offset: usize,
    hash_buffer: [u8; 4096],
    hash_offset: usize,
}

impl<'t> StaticHashVerifyReader<'t> {
    fn fetch_next_l0_hash(&mut self) -> Result<()> {
        self.hash_reader.read_full(&mut self.hash_buffer)?;
        if self.l1_hashs.len() == 0 {
            return Ok(());
        }
        // check this hash
        if self.l1_hash_offset >= HASH_ENTRIES_IN_PAGE {
            self.l1_hash_offset = 0;
            self.l1_hashs = &self.l1_hashs[4096..];
        }
        let c = XvdHashEntry::from_slice({
            let item = &self.l1_hashs[self.l1_hash_offset * HASH_ENTRY_LENGTH
                ..(self.l1_hash_offset + 1) * HASH_ENTRY_LENGTH];
            self.l1_hash_offset += 1;
            item
        });
        let mut sha = sha2::Sha256::new();
        sha.update(&self.hash_buffer);
        let h = sha.finalize();
        if h[0..20] != c.block_hash || u32::from_le_bytes(h[20..24].try_into()?) != c.unit {
            Err(std::io::Error::other(format!(
                "SHA Mismatch HT! at expect follow up warnings"
            )))?;
        }
        Ok(())
    }

    fn next_entry(&mut self) -> Result<XvdHashEntry> {
        Ok(XvdHashEntry::from_slice(
            if self.hash_offset < HASH_ENTRIES_IN_PAGE {
                let item = &self.hash_buffer[self.hash_offset * HASH_ENTRY_LENGTH
                    ..(self.hash_offset + 1) * HASH_ENTRY_LENGTH];
                self.hash_offset += 1;
                item
            } else {
                self.fetch_next_l0_hash()?;
                let item = &self.hash_buffer[0..HASH_ENTRY_LENGTH];
                self.hash_offset = 1;
                item
            },
        ))
    }
}

#[test]
fn test_metadata() {
    let input = r#"{"InstallFeatures": [{ "Id": "SignLanguageBSL", "DisplayName": "BSL Sign Language Packs", "Tags": "BSL" }, { "Id": "SignLanguageASL", "DisplayName": "ASL Sign Language Packs", "Tags": "ASL" }, { "Id": "OnTheDisc", "Hidden": true, "Tags": "OnDisc" }, { "Id": "OffTheDisc", "Hidden": true, "Tags": "OffDisc" }], "InstallRecipes": [{ "Id": "default", "IncludedFeatures": "OnTheDisc;OffTheDisc"}]}"#;
    let metadata: GdkMetadata = serde_json::from_str(input).unwrap();
    assert_eq!(metadata.install_features.len(), 4);
    assert_eq!(metadata.install_recipes.len(), 1);
}
