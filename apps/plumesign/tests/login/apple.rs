//! Stand-ins for the anisette server and for Apple, on one port. plumesign uses
//! it as its proxy, so it asks for Apple's real hosts and nothing in it changes.
//!
//! It turns down what Apple has been seen to turn down:
//! - an identity that writes the OS as `macOS`: HTTP 503 (bitxeno/atvloadly#340)
//! - a password exchange that doesn't name its app: -20970 (nab138/iloader#1648)
//! - an identity or a User-Agent other than the one the device was provisioned
//!   with: -29004. Apple doesn't document this one, it is what the logins that
//!   worked in bitxeno/atvloadly#344 have in common.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use aes_gcm::aead::{AeadInOut, KeyInit as _, consts::U16};
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use plist::{Dictionary, Value};
use sha2::{Digest, Sha256};
use srp::groups::G2048;

pub const USERNAME: &str = "someone@example.com";
pub const PASSWORD: &str = "correct horse";
pub const CODE: &str = "123456";
const APP: &str = "com.apple.gs.xcode.auth";
const ADSID: &str = "000123-08-0a1b2c3d";
const APP_TOKEN: &str = "xcode-token";
const SALT: &[u8] = b"0123456789abcdef";
const ITERATIONS: u32 = 1000;
const SESSION_KEY: [u8; 32] = [7; 32];

/// A request to one of Apple's hosts.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    /// `X-Mme-Client-Info` and the User-Agent.
    pub fn identity(&self) -> (String, String) {
        (
            self.header("x-mme-client-info").to_string(),
            self.header("user-agent").to_string(),
        )
    }

    fn grandslam(&self) -> Dictionary {
        let body: Dictionary = plist::from_bytes(&self.body).unwrap();
        body.get("Request")
            .unwrap()
            .as_dictionary()
            .unwrap()
            .clone()
    }

    /// `init`, `complete` or `apptokens` for GrandSlam, otherwise the path.
    pub fn what(&self) -> String {
        if self.path == "/grandslam/GsService2" {
            let operation = self.grandslam();
            return operation.get("o").unwrap().as_string().unwrap().to_string();
        }
        self.path.clone()
    }
}

#[derive(Default)]
struct State {
    requests: Vec<Request>,
    /// Identities by device ID, from when the device was provisioned.
    devices: HashMap<String, (String, String)>,
    second_factor: Option<&'static str>,
    phone: Option<u64>,
    exchange: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// The identity and the machine ID that the app token was given to.
    token_for: Option<(String, String)>,
    /// Counts the devices, which each get an `adi_pb` of their own.
    provisioned: u32,
}

pub struct Apple {
    pub url: String,
    state: Arc<Mutex<State>>,
}

impl Apple {
    /// `second_factor` is the `au` that Apple answers the password with.
    pub fn start(second_factor: Option<&'static str>, ca_file: &Path) -> Apple {
        let tls = tls_config(ca_file);
        let state = Arc::new(Mutex::new(State {
            second_factor,
            ..State::default()
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());

        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (state, tls) = (shared.clone(), tls.clone());
                std::thread::spawn(move || serve(stream.unwrap(), &state, tls));
            }
        });
        Apple { url, state }
    }

    pub fn provisioned(&self, device_id: &str, identity: (&str, &str)) {
        self.state.lock().unwrap().devices.insert(
            device_id.to_string(),
            (identity.0.to_string(), identity.1.to_string()),
        );
    }

    /// The app token was given to this identity and `adi_pb`.
    pub fn signed_in(&self, client_info: &str, adi_pb: &[u8]) {
        self.state.lock().unwrap().token_for =
            Some((client_info.to_string(), STANDARD.encode(adi_pb)));
    }

    pub fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }

    /// The requests since the last call.
    pub fn take_requests(&self) -> Vec<Request> {
        std::mem::take(&mut self.state.lock().unwrap().requests)
    }

    pub fn phone(&self) -> Option<u64> {
        self.state.lock().unwrap().phone
    }
}

fn tls_config(ca_file: &Path) -> Arc<rustls::ServerConfig> {
    use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa};

    let mut ca = CertificateParams::new(Vec::new());
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = Certificate::from_params(ca).unwrap();
    std::fs::write(ca_file, ca.serialize_pem().unwrap()).unwrap();

    let hosts = ["gsa.apple.com", "developerservices2.apple.com"];
    let server = CertificateParams::new(hosts.map(String::from).to_vec());
    let server = Certificate::from_params(server).unwrap();
    let certificate = server.serialize_der_with_signer(&ca).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(server.serialize_private_key_der());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.into()], key.into())
            .unwrap(),
    )
}

fn serve(mut stream: TcpStream, state: &Mutex<State>, tls: Arc<rustls::ServerConfig>) {
    let mut start = [0; 32];
    let length = stream.peek(&mut start).unwrap_or(0);
    if start[..length].starts_with(b"GET /v3/provisioning_session") {
        return provisioning_session(stream, state);
    }

    let Some(request) = read_request(&mut stream) else {
        return;
    };
    if request.method != "CONNECT" {
        return write_response(&mut stream, anisette(&request));
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
    let connection = rustls::ServerConnection::new(tls).unwrap();
    let mut stream = rustls::StreamOwned::new(connection, stream);
    if let Some(request) = read_request(&mut stream) {
        let response = apple(&request, &mut state.lock().unwrap());
        write_response(&mut stream, response);
        stream.conn.send_close_notify();
        let _ = stream.flush();
    }
}

fn read_request(stream: &mut impl Read) -> Option<Request> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.lines();
    let mut start = lines.next()?.split(' ');
    let (method, path) = (start.next()?.to_string(), start.next()?.to_string());
    let headers: HashMap<_, _> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_lowercase(), value.trim().to_string()))
        .collect();
    let length = headers
        .get("content-length")
        .map_or(0, |n| n.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

type Response = (u16, Vec<u8>);

fn write_response(stream: &mut impl Write, (status, body): Response) {
    let head = format!(
        "HTTP/1.1 {status} \r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
}

fn json(value: serde_json::Value) -> Response {
    (200, value.to_string().into_bytes())
}

fn anisette(request: &Request) -> Response {
    match request.path.as_str() {
        // What mac-ani.jkcoxson.com advertises.
        "/v3/client_info" => json(serde_json::json!({
            "client_info": "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            "user_agent": "akd/1.0 CFNetwork/808.1.4",
        })),
        "/v3/get_headers" => {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            json(serde_json::json!({
                "result": "Headers",
                "X-Apple-I-MD-M": body["adi_pb"],
                "X-Apple-I-MD": "cGFzc3dvcmQ=",
                "X-Apple-I-MD-RINFO": "17106176",
            }))
        }
        path => panic!("unexpected request to the anisette server: {path}"),
    }
}

fn provisioning_session(stream: TcpStream, state: &Mutex<State>) {
    let mut socket = tungstenite::accept(stream).unwrap();
    let adi_pb = {
        let mut state = state.lock().unwrap();
        state.provisioned += 1;
        format!("ADIB {}", state.provisioned)
    };
    for message in [
        serde_json::json!({"result": "GiveIdentifier"}),
        serde_json::json!({"result": "GiveStartProvisioningData"}),
        serde_json::json!({"result": "GiveEndProvisioningData", "cpim": STANDARD.encode("cpim")}),
        serde_json::json!({"result": "ProvisioningSuccess", "adi_pb": STANDARD.encode(adi_pb)}),
    ] {
        if socket.send(message.to_string().into()).is_err() || socket.read().is_err() {
            return;
        }
    }
}

fn xml(value: Dictionary) -> Response {
    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &Value::Dictionary(value)).unwrap();
    (200, body)
}

fn dictionary<const N: usize>(entries: [(&str, Value); N]) -> Dictionary {
    entries
        .map(|(key, value)| (key.to_string(), value))
        .into_iter()
        .collect()
}

fn status(ec: i64, em: &str) -> Dictionary {
    dictionary([("ec", ec.into()), ("em", em.into())])
}

/// `Status` goes next to the other entries of `Response`.
fn grandslam(status: Dictionary, mut response: Dictionary) -> Response {
    response.insert("Status".to_string(), status.into());
    xml(dictionary([("Response", response.into())]))
}

fn apple(request: &Request, state: &mut State) -> Response {
    let device_id = request.header("x-mme-device-id").to_string();
    let empty = (200, Vec::new());
    state.requests.push(request.clone());

    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/grandslam/GsService2/lookup") => {
            let url = |path| Value::from(format!("https://gsa.apple.com/grandslam/{path}"));
            let urls = dictionary([
                ("midStartProvisioning", url("start")),
                ("midFinishProvisioning", url("finish")),
            ]);
            xml(dictionary([("urls", urls.into())]))
        }
        ("POST", "/grandslam/start") => {
            state.devices.insert(device_id, request.identity());
            grandslam(status(0, ""), dictionary([("spim", "c3BpbQ==".into())]))
        }
        ("POST", "/grandslam/finish") => grandslam(
            status(0, ""),
            dictionary([("ptm", "cHRt".into()), ("tk", "dGs=".into())]),
        ),
        ("POST", "/grandslam/GsService2") => {
            let body = request.grandslam();
            let device = body.get("cpd").unwrap().as_dictionary().unwrap();
            let device = device.get("X-Mme-Device-Id").unwrap().as_string().unwrap();
            if request.header("x-mme-client-info").contains("<macOS;") {
                return (503, Vec::new());
            }
            if request.header("x-apple-client-app-name").is_empty() {
                let message = "Your account information was entered incorrectly.";
                return grandslam(status(-20970, message), Dictionary::new());
            }
            if state.devices.get(device) != Some(&request.identity()) {
                let message =
                    "This action could not be completed due to possible environment mismatch.";
                return grandslam(status(-29004, message), Dictionary::new());
            }
            match request.what().as_str() {
                "init" => init(&body, state),
                "complete" => complete(&body, state),
                "apptokens" => app_token(request, &body, state),
                operation => panic!("unexpected operation: {operation}"),
            }
        }
        ("GET", "/auth/verify/trusteddevice") => empty,
        ("GET", "/auth") => {
            let phone = |id: u32, digits: &str| {
                serde_json::json!({
                    "id": id,
                    "numberWithDialCode": format!("+44 •••• ••••{digits}"),
                    "lastTwoDigits": digits,
                    "pushMode": "sms",
                })
            };
            json(serde_json::json!({"trustedPhoneNumbers": [phone(3, "21"), phone(4, "87")]}))
        }
        ("PUT", "/auth/verify/phone") => {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            state.phone = body["phoneNumber"]["id"].as_u64();
            empty
        }
        ("GET", "/grandslam/GsService2/validate") => {
            if request.header("security-code") != CODE {
                return xml(status(-21669, "Incorrect verification code."));
            }
            state.second_factor = None;
            xml(status(0, ""))
        }
        ("POST", "/auth/verify/phone/securitycode") => {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if body["securityCode"]["code"] != CODE
                || body["phoneNumber"]["id"].as_u64() != state.phone
            {
                return (400, Vec::new());
            }
            state.second_factor = None;
            empty
        }
        ("POST", "/services/QH65B2/listTeams.action") => {
            let device = (
                request.header("x-mme-client-info").to_string(),
                request.header("x-apple-i-md-m").to_string(),
            );
            let signed_in =
                request.header("x-apple-gs-token") == APP_TOKEN && state.token_for == Some(device);
            xml(dictionary([
                ("creationTimestamp", "2026-12-27T00:00:00Z".into()),
                ("resultCode", if signed_in { 0 } else { 1100 }.into()),
                (
                    "resultString",
                    "Your session has expired. Please log in.".into(),
                ),
                ("userLocale", "en_US".into()),
                ("protocolVersion", "QH65B2".into()),
                ("responseId", "1".into()),
                ("teams", Value::Array(Vec::new())),
            ]))
        }
        (method, path) => panic!("unexpected request to Apple: {method} {path}"),
    }
}

fn data<'a>(body: &'a Dictionary, key: &str) -> &'a [u8] {
    body.get(key).unwrap().as_data().unwrap()
}

fn init(body: &Dictionary, state: &mut State) -> Response {
    let mut key = [0; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(&Sha256::digest(PASSWORD), SALT, ITERATIONS, &mut key).unwrap();
    let verifier = srp::Client::<G2048, Sha256>::new_with_options(false).compute_verifier(
        USERNAME.as_bytes(),
        &key,
        SALT,
    );
    let secret = uuid::Uuid::new_v4().as_bytes().to_vec();
    let public = srp::Server::<G2048, Sha256>::new().compute_public_ephemeral(&secret, &verifier);
    state.exchange = Some((secret, verifier, data(body, "A2k").to_vec()));
    grandslam(
        status(0, ""),
        dictionary([
            ("s", Value::Data(SALT.to_vec())),
            ("B", Value::Data(public)),
            ("i", ITERATIONS.into()),
            ("c", "cookie".into()),
            ("sp", "s2k".into()),
        ]),
    )
}

fn complete(body: &Dictionary, state: &mut State) -> Response {
    let (secret, verifier, client) = state.exchange.take().unwrap();
    let exchange = srp::Server::<G2048, Sha256>::new()
        .process_reply(USERNAME.as_bytes(), SALT, &secret, &verifier, &client)
        .unwrap();
    let Ok(session_key) = exchange.verify_client(data(body, "M1")) else {
        let message = "Your account information was entered incorrectly.";
        return grandslam(status(-22406, message), Dictionary::new());
    };

    let account = dictionary([
        ("adsid", ADSID.into()),
        ("GsIdmsToken", "idms-token".into()),
        ("fn", "Some".into()),
        ("ln", "One".into()),
        ("sk", Value::Data(SESSION_KEY.to_vec())),
        ("c", Value::Data(b"cookie".to_vec())),
    ]);
    let mut plain = Vec::new();
    plist::to_writer_xml(&mut plain, &Value::Dictionary(account)).unwrap();
    let derive = |name: &str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(session_key).unwrap();
        mac.update(name.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };
    let (key, iv) = (derive("extra data key:"), derive("extra data iv:"));
    let encrypted = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv[..16])
        .unwrap()
        .encrypt_padded_vec::<Pkcs7>(&plain);

    let mut status = status(0, "");
    if let Some(second_factor) = state.second_factor {
        status.insert("au".to_string(), second_factor.into());
    }
    grandslam(
        status,
        dictionary([
            ("M2", Value::Data(exchange.proof().to_vec())),
            ("spd", Value::Data(encrypted)),
        ]),
    )
}

fn app_token(request: &Request, body: &Dictionary, state: &mut State) -> Response {
    let mut mac = Hmac::<Sha256>::new_from_slice(&SESSION_KEY).unwrap();
    mac.update(format!("apptokens{ADSID}{APP}").as_bytes());
    assert_eq!(
        data(body, "checksum"),
        mac.finalize().into_bytes().as_slice()
    );

    let token = dictionary([("token", APP_TOKEN.into())]);
    let tokens = dictionary([("t", dictionary([(APP, token.into())]).into())]);
    let mut encrypted = Vec::new();
    plist::to_writer_xml(&mut encrypted, &Value::Dictionary(tokens)).unwrap();
    let iv = [3; 16];
    aes_gcm::AesGcm::<aes::Aes256, U16>::new(&SESSION_KEY.into())
        .encrypt_in_place(&iv.into(), b"XYZ", &mut encrypted)
        .unwrap();
    let encrypted = [b"XYZ", &iv[..], &encrypted].concat();
    let device = body.get("cpd").unwrap().as_dictionary().unwrap();
    let machine_id = device.get("X-Apple-I-MD-M").unwrap().as_string().unwrap();
    state.token_for = Some((
        request.header("x-mme-client-info").to_string(),
        machine_id.to_string(),
    ));
    grandslam(status(0, ""), dictionary([("et", Value::Data(encrypted))]))
}
