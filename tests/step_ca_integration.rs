use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::tempdir;

#[test]
fn rendered_config_can_start_throwaway_step_ca() {
    if std::env::var("GRAFHOME_CA_RUN_STEP_CA_INTEGRATION").as_deref() != Ok("1") {
        let message =
            "skipping step-ca integration test; set GRAFHOME_CA_RUN_STEP_CA_INTEGRATION=1";
        if std::env::var("GRAFHOME_CA_REQUIRE_STEP_CA_INTEGRATION").as_deref() == Ok("1") {
            panic!("{message}");
        }
        eprintln!("{message}");
        return;
    }
    assert_command_available("step");
    assert_command_available("step-ca");

    let temp = tempdir().unwrap();
    let password = temp.path().join("password");
    let passphrase = ["test", "only", "passphrase"].join("-");
    std::fs::write(&password, format!("{passphrase}\n")).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
    let steppath = temp.path().join("step");

    run(program("step")
        .env("STEPPATH", &steppath)
        .arg("ca")
        .arg("init")
        .arg("--ssh")
        .arg("--deployment-type")
        .arg("standalone")
        .arg("--name")
        .arg("grafhome-ca-test")
        .arg("--dns")
        .arg("ca.example.test")
        .arg("--dns")
        .arg("ca-origin.example.test")
        .arg("--dns")
        .arg("127.0.0.1")
        .arg("--address")
        .arg("127.0.0.1:0")
        .arg("--provisioner")
        .arg("grafhome-host-bootstrap")
        .arg("--password-file")
        .arg(&password)
        .arg("--provisioner-password-file")
        .arg(&password));
    let config_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/site-config");
    let mut model = grafhome_ca::model::SiteModel::load(config_root).unwrap();
    model.deployment.values.insert(
        "GRAFHOME_CA_STATE_DIR".to_owned(),
        temp.path().display().to_string(),
    );
    model
        .deployment
        .values
        .insert("GRAFHOME_CA_ROOT_STEP_BIN".to_owned(), "step".to_owned());
    let rendered = grafhome_ca::render::render(&model).unwrap();
    let ca_json = rendered
        .iter()
        .find(|file| file.path.ends_with("step/config/ca.json"))
        .unwrap();
    let mut config: serde_json::Value = serde_json::from_str(&ca_json.content).unwrap();
    rewrite_state_dir(
        &mut config,
        &model.deployment.values["GRAFHOME_CA_STATE_DIR"],
        temp.path().to_str().unwrap(),
    );
    config["address"] = serde_json::json!(format!("127.0.0.1:{}", free_port()));
    config["dnsNames"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("127.0.0.1"));
    let staged_ca_json = temp.path().join("staged-ca.json");
    std::fs::write(
        &staged_ca_json,
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .unwrap();
    let mut live_config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(steppath.join("config/ca.json")).unwrap()).unwrap();
    let legacy = temp.path().join("legacy-user-enrollment");
    std::fs::create_dir(&legacy).unwrap();
    run(program("step")
        .arg("crypto")
        .arg("jwk")
        .arg("create")
        .arg(legacy.join("public.json"))
        .arg(legacy.join("private.json"))
        .arg("--password-file")
        .arg(&password));
    let legacy_user_public: serde_json::Value =
        serde_json::from_slice(&std::fs::read(legacy.join("public.json")).unwrap()).unwrap();
    let legacy_user_private: serde_json::Value =
        serde_json::from_slice(&std::fs::read(legacy.join("private.json")).unwrap()).unwrap();
    live_config["authority"]["provisioners"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "type": "JWK",
            "name": "grafhome-user-enrollment",
            "key": legacy_user_public,
            "encryptedKey": serde_json::to_string(&legacy_user_private).unwrap()
        }));
    std::fs::write(
        steppath.join("config/ca.json"),
        serde_json::to_vec_pretty(&live_config).unwrap(),
    )
    .unwrap();

    let integration_config = prepare_integration_config(temp.path(), &password);
    run(program(env!("CARGO_BIN_EXE_grafhome-ca"))
        .args(["migrate", "enrollment-provisioner-keys", "--config-root"])
        .arg(&integration_config)
        .env("PATH", temp.path().join("bin")));
    run(program(env!("CARGO_BIN_EXE_grafhome-ca"))
        .args(["migrate", "enrollment-provisioner-keys", "--config-root"])
        .arg(&integration_config)
        .env("PATH", temp.path().join("bin")));
    let jwk_dir = temp.path().join("secrets/provisioners");
    let host_enrollment_password = jwk_dir.join("grafhome-host-bootstrap.password");
    let user_enrollment_password = jwk_dir.join("grafhome-user-enrollment.password");
    assert_ne!(
        std::fs::read(&host_enrollment_password).unwrap(),
        std::fs::read(&password).unwrap()
    );
    assert_ne!(
        std::fs::read(&user_enrollment_password).unwrap(),
        std::fs::read(&password).unwrap()
    );
    assert_ne!(
        std::fs::read(&host_enrollment_password).unwrap(),
        std::fs::read(&user_enrollment_password).unwrap()
    );
    for name in ["grafhome-host-bootstrap", "grafhome-user-enrollment"] {
        assert_migrated_jwk_matches_public(&jwk_dir, name);
    }
    let valid_user_password = std::fs::read(&user_enrollment_password).unwrap();
    std::fs::write(&user_enrollment_password, "wrong-password\n").unwrap();
    let rejected_materialized = temp.path().join("rejected-materialized-ca.json");
    run_fails(
        program(env!("CARGO_BIN_EXE_grafhome-ca"))
            .arg("materialize")
            .arg("--config-root")
            .arg(&integration_config)
            .arg("--live-ca-json")
            .arg(steppath.join("config/ca.json"))
            .arg("--staged-ca-json")
            .arg(&staged_ca_json)
            .arg("--jwk-dir")
            .arg(&jwk_dir)
            .arg("--out-file")
            .arg(&rejected_materialized)
            .env("PATH", temp.path().join("bin")),
    );
    assert!(!rejected_materialized.exists());
    run_fails(
        program(env!("CARGO_BIN_EXE_grafhome-ca"))
            .args(["migrate", "enrollment-provisioner-keys", "--config-root"])
            .arg(&integration_config)
            .env("PATH", temp.path().join("bin")),
    );
    std::fs::write(&user_enrollment_password, valid_user_password).unwrap();
    run(program(env!("CARGO_BIN_EXE_grafhome-ca"))
        .args(["migrate", "enrollment-provisioner-keys", "--config-root"])
        .arg(&integration_config)
        .env("PATH", temp.path().join("bin")));
    for name in ["preserved-user", "preserved-host"] {
        run(program("step")
            .arg("crypto")
            .arg("jwk")
            .arg("create")
            .arg(jwk_dir.join(format!("{name}.pub.json")))
            .arg(jwk_dir.join(format!("{name}.priv.json")))
            .arg("--password-file")
            .arg(&password));
    }
    let preserved_user_key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(jwk_dir.join("preserved-user.pub.json")).unwrap())
            .unwrap();
    let preserved_host_key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(jwk_dir.join("preserved-host.pub.json")).unwrap())
            .unwrap();
    live_config["authority"]["provisioners"]
        .as_array_mut()
        .unwrap()
        .extend([
            serde_json::json!({
                "type": "JWK",
                "name": "grafhome-user-616c696365-70726f78792d686f7374",
                "key": preserved_user_key,
                "encryptedKey": "remove-accidental-secret",
                "claims": {
                    "defaultUserSSHCertDuration": "12h",
                    "maxUserSSHCertDuration": "2562047h"
                },
                "options": {
                    "x509": {"template": "{{ fail \"x509 disabled\" }}"},
                    "ssh": {"template": "{\"type\":\"user\",\"keyId\":{{ toJson .KeyID }},\"principals\":[\"alice\"]}"}
                }
            }),
            serde_json::json!({
                "type": "JWK",
                "name": "grafhome-host-656467652d686f7374",
                "key": preserved_host_key,
                "claims": {
                    "defaultHostSSHCertDuration": "24h",
                    "maxHostSSHCertDuration": "2562047h"
                },
                "options": {
                    "x509": {"template": "{{ fail \"x509 disabled\" }}"},
                    "ssh": {"template": "{\"type\":\"host\",\"keyId\":{{ toJson .KeyID }},\"principals\":[\"edge-host\"]}"}
                }
            }),
        ]);
    let live_for_materialize = temp.path().join("live-with-renewals.json");
    std::fs::write(
        &live_for_materialize,
        serde_json::to_vec_pretty(&live_config).unwrap(),
    )
    .unwrap();
    let materialized_path = temp.path().join("materialized-ca.json");
    run(program(env!("CARGO_BIN_EXE_grafhome-ca"))
        .arg("materialize")
        .arg("--config-root")
        .arg(&integration_config)
        .arg("--live-ca-json")
        .arg(&live_for_materialize)
        .arg("--staged-ca-json")
        .arg(&staged_ca_json)
        .arg("--jwk-dir")
        .arg(&jwk_dir)
        .arg("--out-file")
        .arg(&materialized_path)
        .env("PATH", temp.path().join("bin")));
    let materialized = std::fs::read_to_string(materialized_path).unwrap();
    let mut config: serde_json::Value = serde_json::from_str(&materialized).unwrap();
    assert!(
        config["authority"]["provisioners"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item.get("encryptedKey").is_none())
    );
    let preserved_user = config["authority"]["provisioners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "grafhome-user-616c696365-70726f78792d686f7374")
        .unwrap();
    assert_eq!(preserved_user["key"], preserved_user_key);
    assert_eq!(preserved_user["claims"]["maxUserSSHCertDuration"], "48h");
    let preserved_host = config["authority"]["provisioners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "grafhome-host-656467652d686f7374")
        .unwrap();
    assert_eq!(preserved_host["key"], preserved_host_key);
    assert_eq!(preserved_host["claims"]["maxHostSSHCertDuration"], "720h");
    std::fs::create_dir_all(temp.path().join("step/valuedb")).unwrap();

    let config_path = steppath.join("config/rendered-ca.json");
    config["authority"]["policy"]["ssh"]["host"]["allow"]["dns"] =
        serde_json::json!(["retired-host"]);
    std::fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    let reconciled =
        grafhome_ca::runtime_provisioners::reconcile_claims(&model, &config_path).unwrap();
    assert!(reconciled.authority_policy_updated);
    config = serde_json::from_str(&reconciled.config).unwrap();
    let host_dns = config["authority"]["policy"]["ssh"]["host"]["allow"]["dns"]
        .as_array()
        .unwrap();
    assert!(host_dns.contains(&serde_json::json!("proxy-host")));
    assert!(!host_dns.contains(&serde_json::json!("retired-host")));
    std::fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    {
        let mut child = start_step_ca(&config_path, &password);
        wait_for_health(
            child.as_mut(),
            config["address"].as_str().unwrap(),
            &steppath,
        );
        assert_preserved_renewal_provisioners_sign(
            temp.path(),
            config["address"].as_str().unwrap(),
            &password,
            &jwk_dir,
        );
        assert_effectively_infinite_user_enrollment(
            temp.path(),
            config["address"].as_str().unwrap(),
            &user_enrollment_password,
            &jwk_dir.join("grafhome-user-enrollment.priv.json"),
        );
    }
    let user_enrollment = config["authority"]["provisioners"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|item| item["name"] == "grafhome-user-enrollment")
        .unwrap();
    user_enrollment["claims"]["defaultUserSSHCertDuration"] = serde_json::json!("12h");
    user_enrollment["claims"]["maxUserSSHCertDuration"] = serde_json::json!("168h");
    std::fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    {
        let mut child = start_step_ca(&config_path, &password);
        wait_for_health(
            child.as_mut(),
            config["address"].as_str().unwrap(),
            &steppath,
        );
        assert_long_user_enrollment_rejected(
            temp.path(),
            config["address"].as_str().unwrap(),
            &user_enrollment_password,
            &jwk_dir.join("grafhome-user-enrollment.priv.json"),
        );
    }
    let enrolled_user_key =
        add_test_user_client_provisioner(&model, temp.path(), &config_path, &password);
    let enrolled_host_key = add_test_host_provisioner(&model, temp.path(), &config_path, &password);
    let mut child = start_step_ca(&config_path, &password);
    wait_for_health(
        child.as_mut(),
        config["address"].as_str().unwrap(),
        &steppath,
    );
    assert_enrollment_authority_policy(
        temp.path(),
        config["address"].as_str().unwrap(),
        &host_enrollment_password,
        &user_enrollment_password,
    );
    exercise_public_export_and_host_certificate_lifecycle(CertificateLifecycleContext {
        model: &model,
        temp: temp.path(),
        address: config["address"].as_str().unwrap(),
        password: &password,
        host_enrollment_password: &host_enrollment_password,
        user_enrollment_password: &user_enrollment_password,
        enrolled_host_key: &enrolled_host_key,
        enrolled_user_key: &enrolled_user_key,
    });
}

fn assert_preserved_renewal_provisioners_sign(
    temp: &std::path::Path,
    address: &str,
    password: &std::path::Path,
    jwk_dir: &std::path::Path,
) {
    let cases = [
        (
            "grafhome-user-616c696365-70726f78792d686f7374",
            "preserved-user",
            "alice",
            false,
            "24h",
        ),
        (
            "grafhome-host-656467652d686f7374",
            "preserved-host",
            "edge-host",
            true,
            "168h",
        ),
    ];

    for (issuer, key_name, principal, host, cert_ttl) in cases {
        let key = temp.join(format!("{key_name}-ssh"));
        run(Command::new("ssh-keygen")
            .arg("-t")
            .arg("ed25519")
            .arg("-N")
            .arg("")
            .arg("-f")
            .arg(&key));
        let mut token_command = program("step");
        token_command
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg(principal)
            .arg("--ssh");
        if host {
            token_command.arg("--host");
        }
        token_command
            .arg("--principal")
            .arg(principal)
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg(cert_ttl)
            .arg("--issuer")
            .arg(issuer)
            .arg("--key")
            .arg(jwk_dir.join(format!("{key_name}.priv.json")))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"));
        let signing_token = token(&mut token_command);

        let mut sign_command = program("step");
        sign_command
            .env("STEPPATH", temp.join(format!("{key_name}-step")))
            .arg("ssh")
            .arg("certificate")
            .arg(principal)
            .arg(key.with_extension("pub"));
        if host {
            sign_command.arg("--host");
        } else {
            sign_command.arg("--no-agent");
        }
        sign_command
            .arg("--sign")
            .arg("--token")
            .arg(signing_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force");
        run(&mut sign_command);
        assert!(
            key.with_file_name(format!("{key_name}-ssh-cert.pub"))
                .is_file()
        );
    }
}

fn prepare_integration_config(
    temp: &std::path::Path,
    password: &std::path::Path,
) -> std::path::PathBuf {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/site-config");
    let config_root = temp.join("grafhome-ca");
    copy_dir(&source, &config_root);
    let local_host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    if local_host != "ca-host" {
        let ca_policy = config_root.join("policy/ca.toml");
        let policy = std::fs::read_to_string(&ca_policy).unwrap().replacen(
            "target = \"ca-host\"",
            &format!("target = \"{local_host}\""),
            1,
        );
        std::fs::write(ca_policy, policy).unwrap();
        if !config_root
            .join("policy/hosts")
            .join(format!("{local_host}.toml"))
            .exists()
        {
            std::fs::write(
                config_root
                    .join("policy/hosts")
                    .join(format!("{local_host}.toml")),
                // Host principals must be lowercase; runner hostnames
                // (notably macOS) may not be.
                format!(
                    "ssh_roles = []\nprincipals = [\"test-origin-{}\"]\n",
                    local_host.to_ascii_lowercase()
                ),
            )
            .unwrap();
        }
    }
    let bin = temp.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let step = stdout(Command::new("which").arg("step"));
    std::fs::copy(step.trim(), bin.join("step")).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(bin.join("step"), std::fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["chmod", "chown", "ssh-keygen", "sshd", "systemctl"] {
        write_executable(&bin.join(name), "#!/bin/sh\nexit 0\n");
    }
    let host_key = temp.join("load-root-model-host-key");
    std::fs::write(&host_key, "test-only-host-key\n").unwrap();
    let deployment_path = config_root.join("config/deployment.env");
    let deployment = std::fs::read_to_string(&deployment_path)
        .unwrap()
        .replace(
            "GRAFHOME_CA_STATE_DIR=/srv/example-ca",
            &format!("GRAFHOME_CA_STATE_DIR={}", temp.display()),
        )
        .replace(
            "GRAFHOME_CA_SERVER_STEPPATH=/etc/step/grafhome",
            &format!(
                "GRAFHOME_CA_SERVER_STEPPATH={}",
                temp.join("server-step").display()
            ),
        )
        .replace(
            "GRAFHOME_CA_ROOT_STEP_BIN=/root/.local/bin/step",
            &format!("GRAFHOME_CA_ROOT_STEP_BIN={}", bin.join("step").display()),
        )
        .replace(
            "GRAFHOME_CA_HOST_KEY_PATH=/etc/ssh/ssh_host_ed25519_key",
            &format!("GRAFHOME_CA_HOST_KEY_PATH={}", host_key.display()),
        )
        .replace(
            "GRAFHOME_CA_PASSWORD_FILE=/srv/example-ca/secrets/intermediate_ca_password",
            &format!("GRAFHOME_CA_PASSWORD_FILE={}", password.display()),
        );
    std::fs::write(deployment_path, deployment).unwrap();
    config_root
}

fn copy_dir(source: &std::path::Path, destination: &std::path::Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn write_executable(path: &std::path::Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn assert_migrated_jwk_matches_public(jwk_dir: &std::path::Path, name: &str) {
    let private = jwk_dir.join(format!("{name}.priv.json"));
    let password = jwk_dir.join(format!("{name}.password"));
    let encrypted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&private).unwrap()).unwrap();
    for member in ["protected", "iv", "ciphertext", "tag", "encrypted_key"] {
        assert!(encrypted[member].is_string(), "missing JWE member {member}");
    }
    let directory = tempdir().unwrap();
    let plaintext = directory.path().join("plaintext.jwk");
    run(program("step")
        .arg("crypto")
        .arg("key")
        .arg("format")
        .arg(&private)
        .arg("--jwk")
        .arg("--password-file")
        .arg(&password)
        .arg("--out")
        .arg(&plaintext)
        .arg("--insecure")
        .arg("--no-password"));
    let plaintext: serde_json::Value =
        serde_json::from_slice(&std::fs::read(plaintext).unwrap()).unwrap();
    let public: serde_json::Value =
        serde_json::from_slice(&std::fs::read(jwk_dir.join(format!("{name}.pub.json"))).unwrap())
            .unwrap();
    assert_eq!(
        jwk_public_material(&plaintext),
        jwk_public_material(&public)
    );
}

fn jwk_public_material(jwk: &serde_json::Value) -> serde_json::Value {
    let object = jwk.as_object().unwrap();
    let members: &[&str] = match object["kty"].as_str().unwrap() {
        "EC" => &["crv", "kty", "x", "y"],
        "OKP" => &["crv", "kty", "x"],
        "RSA" => &["e", "kty", "n"],
        other => panic!("unexpected JWK type {other}"),
    };
    serde_json::Value::Object(
        members
            .iter()
            .map(|member| ((*member).to_owned(), object[*member].clone()))
            .collect(),
    )
}

fn assert_effectively_infinite_user_enrollment(
    temp: &std::path::Path,
    address: &str,
    password: &std::path::Path,
    enrollment_key: &std::path::Path,
) {
    let key = temp.join("effectively-infinite-user");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&key));
    let enrollment_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("2562047h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&key.with_extension("pub"))
            ))
            .arg("--issuer")
            .arg("grafhome-user-enrollment")
            .arg("--key")
            .arg(enrollment_key)
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run(program("step")
        .env("STEPPATH", temp.join("effectively-infinite-step"))
        .arg("ssh")
        .arg("certificate")
        .arg("alice")
        .arg(key.with_extension("pub"))
        .arg("--sign")
        .arg("--token")
        .arg(enrollment_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force")
        .arg("--no-agent"));
    run(Command::new("ssh-keygen")
        .arg("-L")
        .arg("-f")
        .arg(key.with_file_name("effectively-infinite-user-cert.pub")));
    let output = program("step")
        .arg("ssh")
        .arg("inspect")
        .arg(key.with_file_name("effectively-infinite-user-cert.pub"))
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "step ssh inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let certificate: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(certificate["Type"], "user");
    assert_eq!(certificate["Principals"], serde_json::json!(["alice"]));
    let valid_after_year = certificate["ValidAfter"].as_str().unwrap()[..4]
        .parse::<i32>()
        .unwrap();
    let valid_before_year = certificate["ValidBefore"].as_str().unwrap()[..4]
        .parse::<i32>()
        .unwrap();
    assert!(
        valid_before_year - valid_after_year >= 290,
        "effectively-infinite certificate validity was unexpectedly short: {} to {}",
        certificate["ValidAfter"],
        certificate["ValidBefore"]
    );
}

/// Prepares a program that is `step`, or runs it.
///
/// `step` looks into its home before anything else, also for `step version`, and
/// fails when that cannot exist, as the home that `tests/lib/clean-env.sh` leaves.
/// This one belongs to the build. All lasting files go below `STEPPATH`.
fn program(name: &str) -> Command {
    let mut command = Command::new(name);
    command.env("HOME", env!("CARGO_TARGET_TMPDIR"));
    command
}

fn assert_command_available(command: &str) {
    let status = program(command)
        .arg("version")
        .status()
        .unwrap_or_else(|err| {
            panic!("{command} is required for GRAFHOME_CA_RUN_STEP_CA_INTEGRATION=1: {err}")
        });
    assert!(status.success(), "{command} version failed");
}

fn start_step_ca(config: &std::path::Path, password: &std::path::Path) -> StepCaChild {
    let child = program("step-ca")
        .arg(config)
        .arg("--password-file")
        .arg(password)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    StepCaChild::new(child)
}

fn run(command: &mut Command) {
    let debug = format!("{command:?}");
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {debug}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn rewrite_state_dir(value: &mut serde_json::Value, from: &str, to: &str) {
    match value {
        serde_json::Value::String(text) => {
            *text = text.replace(from, to);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                rewrite_state_dir(item, from, to);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                rewrite_state_dir(item, from, to);
            }
        }
        _ => {}
    }
}

struct StepCaChild {
    child: Child,
}

impl StepCaChild {
    fn new(child: Child) -> Self {
        Self { child }
    }
}

impl AsMut<Child> for StepCaChild {
    fn as_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for StepCaChild {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn wait_for_health(child: &mut Child, address: &str, steppath: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("step-ca exited before health check succeeded: {status}");
        }
        let status = program("step")
            .arg("ca")
            .arg("health")
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(steppath.join("certs/root_ca.crt"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        if status.success() {
            return;
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!("step-ca did not become healthy");
}

fn assert_long_user_enrollment_rejected(
    temp: &std::path::Path,
    address: &str,
    password: &std::path::Path,
    enrollment_key: &std::path::Path,
) {
    let key = temp.join("stale-limit-user");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&key));
    let enrollment_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("8760h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&key.with_extension("pub"))
            ))
            .arg("--issuer")
            .arg("grafhome-user-enrollment")
            .arg("--key")
            .arg(enrollment_key)
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    let output = program("step")
        .env("STEPPATH", temp.join("stale-client-step"))
        .arg("ssh")
        .arg("certificate")
        .arg("alice")
        .arg(key.with_extension("pub"))
        .arg("--sign")
        .arg("--token")
        .arg(enrollment_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force")
        .arg("--no-agent")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "stale enrollment issuer unexpectedly accepted an 8760h certificate"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("greater than maximum accepted duration"),
        "unexpected stale-limit error:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_enrollment_authority_policy(
    temp: &std::path::Path,
    address: &str,
    host_password: &std::path::Path,
    user_password: &std::path::Path,
) {
    let key = temp.join("disallowed-user");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&key));
    let disallowed_user_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("mallory")
            .arg("--ssh")
            .arg("--principal")
            .arg("mallory")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&key.with_extension("pub"))
            ))
            .arg("--issuer")
            .arg("grafhome-user-enrollment")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-user-enrollment.priv.json"))
            .arg("--password-file")
            .arg(user_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", temp.join("disallowed-user-step"))
            .arg("ssh")
            .arg("certificate")
            .arg("mallory")
            .arg(key.with_extension("pub"))
            .arg("--sign")
            .arg("--token")
            .arg(disallowed_user_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force")
            .arg("--no-agent"),
    );

    let key = temp.join("disallowed-host");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&key));
    let disallowed_host_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("attacker.example.test")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("attacker.example.test")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&key.with_extension("pub"))
            ))
            .arg("--issuer")
            .arg("grafhome-host-bootstrap")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-host-bootstrap.priv.json"))
            .arg("--password-file")
            .arg(host_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", temp.join("disallowed-host-step"))
            .arg("ssh")
            .arg("certificate")
            .arg("attacker.example.test")
            .arg(key.with_extension("pub"))
            .arg("--host")
            .arg("--sign")
            .arg("--token")
            .arg(disallowed_host_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force"),
    );
}

struct CertificateLifecycleContext<'a> {
    model: &'a grafhome_ca::model::SiteModel,
    temp: &'a std::path::Path,
    address: &'a str,
    password: &'a std::path::Path,
    host_enrollment_password: &'a std::path::Path,
    user_enrollment_password: &'a std::path::Path,
    enrolled_host_key: &'a std::path::Path,
    enrolled_user_key: &'a std::path::Path,
}

fn exercise_public_export_and_host_certificate_lifecycle(context: CertificateLifecycleContext<'_>) {
    let CertificateLifecycleContext {
        model,
        temp,
        address,
        password,
        host_enrollment_password,
        user_enrollment_password,
        enrolled_host_key,
        enrolled_user_key,
    } = context;
    let public_dir = temp.join("public");
    // The library starts `step` from this process, which has no home for it.
    let step_with_home = temp.join("step-with-home");
    write_executable(
        &step_with_home,
        &format!(
            "#!/bin/sh\nHOME='{}' exec step \"$@\"\n",
            env!("CARGO_TARGET_TMPDIR")
        ),
    );
    let mut model = model.clone();
    model.deployment.values.insert(
        "GRAFHOME_CA_ROOT_STEP_BIN".to_owned(),
        step_with_home.display().to_string(),
    );
    let public_files = grafhome_ca::public_material::collect(&model).unwrap();
    grafhome_ca::public_material::write(&public_files, &public_dir).unwrap();
    let fingerprint = std::fs::read_to_string(public_dir.join("root_fingerprint")).unwrap();
    let known_hosts = std::fs::read_to_string(public_dir.join("ssh_known_hosts")).unwrap();
    assert!(known_hosts.contains("@cert-authority"));
    assert!(known_hosts.contains("ca-origin.example.test"));

    let client_steppath = temp.join("client-step");
    run(program("step")
        .env("STEPPATH", &client_steppath)
        .arg("ca")
        .arg("bootstrap")
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--fingerprint")
        .arg(fingerprint.trim()));

    let host_key = enrolled_host_key.to_path_buf();
    let host_public_key = host_key.with_extension("pub");
    let host_cert = host_key.with_file_name("ssh_host_ed25519_key-cert.pub");
    let host_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("laptop-a")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("laptop-a")
            .arg("--principal")
            .arg("laptop-a.example.test")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("168h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&host_public_key)
            ))
            .arg("--issuer")
            .arg("grafhome-host-bootstrap")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-host-bootstrap.priv.json"))
            .arg("--password-file")
            .arg(host_enrollment_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run(program("step")
        .env("STEPPATH", &client_steppath)
        .arg("ssh")
        .arg("certificate")
        .arg("laptop-a")
        .arg(&host_public_key)
        .arg("--host")
        .arg("--sign")
        .arg("--token")
        .arg(host_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force"));
    assert!(host_cert.exists());

    let host_refresh_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("laptop-a")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("laptop-a")
            .arg("--principal")
            .arg("laptop-a.example.test")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("168h")
            .arg("--issuer")
            .arg("grafhome-host-6c6170746f702d61")
            .arg("--key")
            .arg(temp.join("laptop-a-renewal.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run(program("step")
        .env("STEPPATH", &client_steppath)
        .arg("ssh")
        .arg("certificate")
        .arg("laptop-a")
        .arg(&host_public_key)
        .arg("--host")
        .arg("--sign")
        .arg("--token")
        .arg(host_refresh_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force"));

    let alternate_host_key = temp.join("alternate-host-key");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&alternate_host_key));
    let mismatched_host_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("laptop-a")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("laptop-a")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("168h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&host_public_key)
            ))
            .arg("--issuer")
            .arg("grafhome-host-bootstrap")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-host-bootstrap.priv.json"))
            .arg("--password-file")
            .arg(host_enrollment_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("laptop-a")
            .arg(alternate_host_key.with_extension("pub"))
            .arg("--host")
            .arg("--sign")
            .arg("--token")
            .arg(mismatched_host_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force"),
    );
    let mismatched_host_refresh_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("laptop-a")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("laptop-a")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("168h")
            .arg("--issuer")
            .arg("grafhome-host-6c6170746f702d61")
            .arg("--key")
            .arg(temp.join("laptop-a-renewal.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("laptop-a")
            .arg(alternate_host_key.with_extension("pub"))
            .arg("--host")
            .arg("--sign")
            .arg("--token")
            .arg(mismatched_host_refresh_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force"),
    );

    let user_key = enrolled_user_key.to_path_buf();
    let user_public_key = user_key.with_extension("pub");
    let user_cert = user_key.with_file_name("id_ed25519-cert.pub");
    let user_enrollment_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("8760h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&user_public_key)
            ))
            .arg("--issuer")
            .arg("grafhome-user-enrollment")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-user-enrollment.priv.json"))
            .arg("--password-file")
            .arg(user_enrollment_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run(program("step")
        .env("STEPPATH", &client_steppath)
        .arg("ssh")
        .arg("certificate")
        .arg("alice")
        .arg(&user_public_key)
        .arg("--sign")
        .arg("--token")
        .arg(user_enrollment_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force")
        .arg("--no-agent"));
    assert!(user_cert.exists());

    let alternate_user_key = temp.join("alternate-user-key");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&alternate_user_key));
    let mismatched_user_token = token(
        program("step")
            .env("STEPPATH", temp.join("step"))
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("15m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--set")
            .arg(format!(
                "grafhomeSSHPublicKey={}",
                ssh_public_key_blob(&user_public_key)
            ))
            .arg("--issuer")
            .arg("grafhome-user-enrollment")
            .arg("--key")
            .arg(temp.join("secrets/provisioners/grafhome-user-enrollment.priv.json"))
            .arg("--password-file")
            .arg(user_enrollment_password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("alice")
            .arg(alternate_user_key.with_extension("pub"))
            .arg("--sign")
            .arg("--token")
            .arg(mismatched_user_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force")
            .arg("--no-agent"),
    );

    let mismatched_user_refresh_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--issuer")
            .arg("grafhome-user-616c696365-63612d686f7374")
            .arg("--key")
            .arg(temp.join("alice-ca-host.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("alice")
            .arg(alternate_user_key.with_extension("pub"))
            .arg("--sign")
            .arg("--token")
            .arg(mismatched_user_refresh_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force")
            .arg("--no-agent"),
    );

    let excessive_refresh_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("8760h")
            .arg("--issuer")
            .arg("grafhome-user-616c696365-63612d686f7374")
            .arg("--key")
            .arg(temp.join("alice-ca-host.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("alice")
            .arg(&user_public_key)
            .arg("--sign")
            .arg("--token")
            .arg(excessive_refresh_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force")
            .arg("--no-agent"),
    );

    let user_refresh_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("alice")
            .arg("--ssh")
            .arg("--principal")
            .arg("alice")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--issuer")
            .arg("grafhome-user-616c696365-63612d686f7374")
            .arg("--key")
            .arg(temp.join("alice-ca-host.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run(program("step")
        .env("STEPPATH", &client_steppath)
        .arg("ssh")
        .arg("certificate")
        .arg("alice")
        .arg(&user_public_key)
        .arg("--sign")
        .arg("--token")
        .arg(user_refresh_token.trim())
        .arg("--ca-url")
        .arg(format!("https://{address}"))
        .arg("--root")
        .arg(temp.join("step/certs/root_ca.crt"))
        .arg("--force")
        .arg("--no-agent"));
    assert!(user_cert.exists());

    let x509_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("attacker.example")
            .arg("--issuer")
            .arg("grafhome-user-616c696365-63612d686f7374")
            .arg("--key")
            .arg(temp.join("alice-ca-host.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("certificate")
            .arg("attacker.example")
            .arg(temp.join("attacker.crt"))
            .arg(temp.join("attacker.key"))
            .arg("--token")
            .arg(x509_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force"),
    );

    let user_host_token = token(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ca")
            .arg("token")
            .arg("user-owned-host")
            .arg("--ssh")
            .arg("--host")
            .arg("--principal")
            .arg("user-owned-host")
            .arg("--not-after")
            .arg("5m")
            .arg("--cert-not-after")
            .arg("24h")
            .arg("--issuer")
            .arg("grafhome-user-616c696365-63612d686f7374")
            .arg("--key")
            .arg(temp.join("alice-ca-host.priv.json"))
            .arg("--password-file")
            .arg(password)
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt")),
    );
    let user_owned_host_key = temp.join("user-owned-host");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&user_owned_host_key));
    let user_owned_host_cert = temp.join("user-owned-host-cert.pub");
    run_fails(
        program("step")
            .env("STEPPATH", &client_steppath)
            .arg("ssh")
            .arg("certificate")
            .arg("user-owned-host")
            .arg(user_owned_host_key.with_extension("pub"))
            .arg("--host")
            .arg("--sign")
            .arg("--token")
            .arg(user_host_token.trim())
            .arg("--ca-url")
            .arg(format!("https://{address}"))
            .arg("--root")
            .arg(temp.join("step/certs/root_ca.crt"))
            .arg("--force"),
    );
    assert!(!user_owned_host_cert.exists());
}

fn add_test_user_client_provisioner(
    model: &grafhome_ca::model::SiteModel,
    temp: &std::path::Path,
    config_path: &std::path::Path,
    password: &std::path::Path,
) -> std::path::PathBuf {
    let public_jwk = temp.join("alice-ca-host.pub.json");
    let private_jwk = temp.join("alice-ca-host.priv.json");
    run(program("step")
        .arg("crypto")
        .arg("jwk")
        .arg("create")
        .arg(&public_jwk)
        .arg(&private_jwk)
        .arg("--password-file")
        .arg(password));
    let ssh_key = temp.join("id_ed25519");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&ssh_key));
    let template = temp.join("alice-ca-host.tpl");
    let unbound = r#"{
  "type": "user",
  "keyId": {{ toJson .KeyID }},
  "principals": ["alice"],
  "criticalOptions": {{ toJson .CriticalOptions }},
  "extensions": {{ toJson .Extensions }}
}
"#;
    let bound = grafhome_ca::runtime_provisioners::bind_ssh_template(
        unbound,
        &std::fs::read_to_string(ssh_key.with_extension("pub")).unwrap(),
    )
    .unwrap();
    std::fs::write(&template, bound).unwrap();
    let text = grafhome_ca::runtime_provisioners::reconcile_user_client(
        model,
        config_path,
        &public_jwk,
        "grafhome-user-616c696365-63612d686f7374",
        template.to_str().unwrap(),
    )
    .unwrap();
    let config: serde_json::Value = serde_json::from_str(&text).unwrap();
    let provisioner = config["authority"]["provisioners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "grafhome-user-616c696365-63612d686f7374")
        .unwrap();
    assert!(provisioner["claims"]["defaultHostSSHCertDuration"].is_null());
    assert!(provisioner["claims"]["maxHostSSHCertDuration"].is_null());
    let user_enrollment = config["authority"]["provisioners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "grafhome-user-enrollment")
        .unwrap();
    assert_eq!(
        user_enrollment["claims"]["maxUserSSHCertDuration"],
        "2562047h"
    );
    std::fs::write(config_path, text).unwrap();
    ssh_key
}

fn add_test_host_provisioner(
    model: &grafhome_ca::model::SiteModel,
    temp: &std::path::Path,
    config_path: &std::path::Path,
    password: &std::path::Path,
) -> std::path::PathBuf {
    let public_jwk = temp.join("laptop-a-renewal.pub.json");
    let private_jwk = temp.join("laptop-a-renewal.priv.json");
    run(program("step")
        .arg("crypto")
        .arg("jwk")
        .arg("create")
        .arg(&public_jwk)
        .arg(&private_jwk)
        .arg("--password-file")
        .arg(password));
    let ssh_key = temp.join("ssh_host_ed25519_key");
    run(Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&ssh_key));
    let template = temp.join("laptop-a.tpl");
    let unbound = r#"{
  "type": "host",
  "keyId": {{ toJson .KeyID }},
  "principals": ["laptop-a", "laptop-a.example.test"],
  "criticalOptions": {{ toJson .CriticalOptions }},
  "extensions": {{ toJson .Extensions }}
}
"#;
    let bound = grafhome_ca::runtime_provisioners::bind_ssh_template(
        unbound,
        &std::fs::read_to_string(ssh_key.with_extension("pub")).unwrap(),
    )
    .unwrap();
    std::fs::write(&template, bound).unwrap();
    let text = grafhome_ca::runtime_provisioners::reconcile_host(
        model,
        config_path,
        &public_jwk,
        "grafhome-host-6c6170746f702d61",
        template.to_str().unwrap(),
    )
    .unwrap();
    std::fs::write(config_path, text).unwrap();
    ssh_key
}

fn token(command: &mut Command) -> String {
    let debug = format!("{command:?}");
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "token command failed: {debug}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn ssh_public_key_blob(path: &std::path::Path) -> String {
    grafhome_ca::runtime_provisioners::ssh_public_key_blob(&std::fs::read_to_string(path).unwrap())
        .unwrap()
}

fn stdout(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run_fails(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        !output.status.success(),
        "command unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Assert the CA itself refused `command`, in the words of `refusal`.
///
/// A bare non-zero exit also covers CLI usage errors that never reach the CA, so
/// that alone cannot show a control works.
fn run_refused_with(command: &mut Command, refusal: &str) {
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains(refusal),
        "expected a CA refusal containing {refusal:?}, status {:?}\nstderr:\n{stderr}",
        output.status
    );
}

/// Assert the CA refused `command` for lack of authorization.
fn run_refused(command: &mut Command) {
    run_refused_with(command, "lacked necessary authorization");
}

const X509_NAME: &str = "edge-host.example.test";
const FOREIGN_NAME: &str = "other.example.test";

/// One throwaway `step-ca` holding a single enrolled X.509 provisioner.
struct X509Ca {
    temp: tempfile::TempDir,
    address: String,
    provisioner: String,
    child: StepCaChild,
}

/// Start a CA for `role`, or return `None` when the suite is not requested.
fn x509_ca(role: grafhome_ca::policy::X509Role) -> Option<X509Ca> {
    x509_ca_for(role, &[X509_NAME])
}

/// Start a CA whose provisioner pins `names`, or return `None` likewise.
fn x509_ca_for(role: grafhome_ca::policy::X509Role, names: &[&str]) -> Option<X509Ca> {
    if std::env::var("GRAFHOME_CA_RUN_STEP_CA_INTEGRATION").as_deref() != Ok("1") {
        let message =
            "skipping step-ca integration test; set GRAFHOME_CA_RUN_STEP_CA_INTEGRATION=1";
        if std::env::var("GRAFHOME_CA_REQUIRE_STEP_CA_INTEGRATION").as_deref() == Ok("1") {
            panic!("{message}");
        }
        eprintln!("{message}");
        return None;
    }
    assert_command_available("step");
    assert_command_available("step-ca");

    let temp = tempdir().unwrap();
    let password = temp.path().join("password");
    std::fs::write(&password, ["test", "only", "passphrase"].join("-")).unwrap();
    let steppath = temp.path().join("step");
    run(program("step")
        .env("STEPPATH", &steppath)
        .args(["ca", "init", "--ssh", "--deployment-type", "standalone"])
        .args(["--name", "grafhome-ca-test", "--dns", "127.0.0.1"])
        .args(["--dns", "localhost"])
        .args(["--address", "127.0.0.1:0", "--provisioner", "bootstrap"])
        .arg("--password-file")
        .arg(&password)
        .arg("--provisioner-password-file")
        .arg(&password));
    run(program("step")
        .args(["crypto", "keypair"])
        .arg(temp.path().join("enrolled.pub"))
        .arg(temp.path().join("enrolled.key"))
        .args([
            "--kty",
            "EC",
            "--crv",
            "P-256",
            "--no-password",
            "--insecure",
        ]));
    run(program("step")
        .args(["crypto", "jwk", "create"])
        .arg(temp.path().join("renewal.pub.json"))
        .arg(temp.path().join("renewal.priv.json"))
        .arg("--password-file")
        .arg(&password));

    let cert = grafhome_ca::policy::X509Cert {
        host: "edge-host".to_owned(),
        name: "nfs-client".to_owned(),
        role,
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        ttl: "24h".to_owned(),
        ca_endpoint: "ca_origin".to_owned(),
        after_renew: Vec::new(),
        status: grafhome_ca::policy::Status::Active,
    };
    let key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("renewal.pub.json")).unwrap())
            .unwrap();
    let public_key = std::fs::read_to_string(temp.path().join("enrolled.pub")).unwrap();
    let desired = grafhome_ca::x509::x509_provisioner(key, &cert, &public_key).unwrap();
    let config_path = steppath.join("config/ca.json");
    let text = grafhome_ca::runtime_provisioners::reconcile_x509(&config_path, desired).unwrap();
    let mut config: serde_json::Value = serde_json::from_str(&text).unwrap();
    let address = format!("127.0.0.1:{}", free_port());
    config["address"] = serde_json::json!(address);
    // These SSH templates resolve under `STEPPATH`, and `start_step_ca` runs without it.
    config.as_object_mut().unwrap().remove("templates");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

    let mut child = start_step_ca(&config_path, &password);
    wait_for_health(child.as_mut(), &address, &steppath);
    Some(X509Ca {
        address,
        provisioner: grafhome_ca::x509::x509_provisioner_name(&cert.host, &cert.name),
        child,
        temp,
    })
}

impl X509Ca {
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.temp.path().join(name)
    }

    fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    /// Point `command` at this CA.
    fn with_ca<'a>(&self, command: &'a mut Command) -> &'a mut Command {
        command
            .env("STEPPATH", self.path("step"))
            .arg("--ca-url")
            .arg(self.url())
            .arg("--root")
            .arg(self.path("step/certs/root_ca.crt"))
    }

    fn token(&self, subject: &str) -> String {
        let mut command = program("step");
        command
            .args(["ca", "token", subject, "--san", subject])
            .arg("--issuer")
            .arg(&self.provisioner)
            .arg("--key")
            .arg(self.path("renewal.priv.json"))
            .arg("--password-file")
            .arg(self.path("password"));
        token(self.with_ca(&mut command)).trim().to_owned()
    }

    /// Create a CSR for `key` carrying `extra` as its step CSR template fields.
    fn csr(&self, subject: &str, key: &str, extra: serde_json::Value) -> std::path::PathBuf {
        let mut fields = serde_json::json!({
            "subject": {"commonName": subject},
            "sans": [{"type": "dns", "value": subject}],
        });
        for (name, value) in extra.as_object().unwrap() {
            fields[name] = value.clone();
        }
        let template = self.path("csr.tpl");
        std::fs::write(&template, fields.to_string()).unwrap();
        let csr = self.path("request.csr");
        run(program("step")
            .args(["certificate", "create", subject])
            .arg(&csr)
            .arg("--csr")
            .arg("--key")
            .arg(self.path(key))
            .arg("--template")
            .arg(&template)
            .args(["--no-password", "--insecure", "--force"]));
        csr
    }

    fn sign_command(&self, csr: &std::path::Path, subject: &str) -> Command {
        let mut command = program("step");
        command
            .args(["ca", "sign"])
            .arg(csr)
            .arg(self.path("issued.crt"))
            .arg("--token")
            .arg(self.token(subject))
            .arg("--force");
        self.with_ca(&mut command);
        command
    }

    /// Issue a certificate and return `step certificate inspect`'s description.
    fn issue(&self, csr: &std::path::Path, subject: &str) -> serde_json::Value {
        run(&mut self.sign_command(csr, subject));
        serde_json::from_str(&stdout(
            program("step")
                .args(["certificate", "inspect", "--format", "json"])
                .arg(self.path("issued.crt")),
        ))
        .unwrap()
    }
}

/// Assert the issued certificate says exactly what the template pins.
fn assert_pinned(certificate: &serde_json::Value, usage: &str) {
    assert_eq!(
        certificate["subject"]["common_name"],
        serde_json::json!([X509_NAME])
    );
    assert_eq!(certificate["names"], serde_json::json!([X509_NAME]));
    let extended = certificate["extensions"]["extended_key_usage"]
        .as_object()
        .unwrap();
    assert_eq!(
        extended.keys().collect::<Vec<_>>(),
        [usage],
        "expected a single EKU"
    );
    assert_eq!(
        certificate["extensions"]["key_usage"]["digital_signature"],
        true
    );
    assert!(certificate["extensions"].get("basic_constraints").is_none());
}

#[test]
fn jwk_issues_only_pinned_names() {
    use grafhome_ca::policy::X509Role;
    let Some(ca) = x509_ca(X509Role::Client) else {
        return;
    };
    let expected = ca.csr(X509_NAME, "enrolled.key", serde_json::json!({}));
    assert_pinned(&ca.issue(&expected, X509_NAME), "client_auth");

    // A valid token for a foreign name still yields only the pinned one.
    let foreign = ca.csr(FOREIGN_NAME, "enrolled.key", serde_json::json!({}));
    let certificate = ca.issue(&foreign, FOREIGN_NAME);
    assert_pinned(&certificate, "client_auth");
    assert!(!certificate.to_string().contains(FOREIGN_NAME));
}

#[test]
fn jwk_issues_only_declared_eku() {
    use grafhome_ca::policy::X509Role;
    for (role, usage) in [
        (X509Role::Server, "server_auth"),
        (X509Role::Client, "client_auth"),
    ] {
        let Some(ca) = x509_ca(role) else {
            return;
        };
        let csr = ca.csr(X509_NAME, "enrolled.key", serde_json::json!({}));
        assert_pinned(&ca.issue(&csr, X509_NAME), usage);
    }
}

#[test]
fn jwk_refuses_unenrolled_public_key() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    // The guard names an EC key it rejects. An Ed25519 key has no curve for it to
    // read, so the template fails in execution, which step-ca reports as a 500.
    let mismatch = "certificate public key does not match enrollment";
    for (kty, curve, refusal) in [
        ("EC", "P-256", mismatch),
        ("EC", "P-384", mismatch),
        ("OKP", "Ed25519", "Internal Server Error"),
    ] {
        run(program("step")
            .args(["crypto", "keypair"])
            .arg(ca.path("other.pub"))
            .arg(ca.path("other.key"))
            .args(["--kty", kty, "--crv", curve])
            .args(["--no-password", "--insecure", "--force"]));
        let csr = ca.csr(X509_NAME, "other.key", serde_json::json!({}));
        run_refused_with(&mut ca.sign_command(&csr, X509_NAME), refusal);
        assert!(!ca.path("issued.crt").exists(), "{curve} was issued");
    }

    // That 500 alone could mean a broken template, so show this one still issues.
    let enrolled = ca.csr(X509_NAME, "enrolled.key", serde_json::json!({}));
    assert_pinned(&ca.issue(&enrolled, X509_NAME), "client_auth");
}

#[test]
fn csr_extensions_are_ignored() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Server) else {
        return;
    };
    let csr = ca.csr(
        X509_NAME,
        "enrolled.key",
        serde_json::json!({
            "extKeyUsage": ["serverAuth", "clientAuth", "codeSigning"],
            "basicConstraints": {"isCA": true, "maxPathLen": 0},
            "extensions": [{"id": "1.2.3.4", "value": "AQID"}],
        }),
    );

    let certificate = ca.issue(&csr, X509_NAME);

    assert_pinned(&certificate, "server_auth");
    assert!(!certificate.to_string().contains("1.2.3.4"));
}

#[test]
fn x509_provisioner_refuses_ssh_sign() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    let mut command = program("step");
    command
        .args(["ca", "token", "alice", "--ssh", "--principal", "alice"])
        .args(["--not-after", "5m", "--cert-not-after", "1h"])
        .arg("--issuer")
        .arg(&ca.provisioner)
        .arg("--key")
        .arg(ca.path("renewal.priv.json"))
        .arg("--password-file")
        .arg(ca.path("password"));
    let signing_token = token(ca.with_ca(&mut command));
    let ssh_key = ca.path("ssh-key");
    run(Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&ssh_key));

    let mut sign = program("step");
    sign.args(["ssh", "certificate", "alice"])
        .arg(ssh_key.with_extension("pub"))
        .args([
            "--no-agent",
            "--sign",
            "--token",
            signing_token.trim(),
            "--force",
        ]);
    ca.with_ca(&mut sign);
    run_refused(&mut sign);

    assert!(!ca.path("ssh-key-cert.pub").exists());
}

#[test]
fn renew_endpoint_refused() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    let csr = ca.csr(X509_NAME, "enrolled.key", serde_json::json!({}));
    ca.issue(&csr, X509_NAME);
    let issued = std::fs::read(ca.path("issued.crt")).unwrap();

    let mut renew = program("step");
    renew.args(["ca", "renew", "--force", "--out"]);
    renew.arg(ca.path("renewed.crt"));
    ca.with_ca(&mut renew);
    renew
        .arg(ca.path("issued.crt"))
        .arg(ca.path("enrolled.key"));
    run_refused(&mut renew);

    let mut rekey = program("step");
    rekey.args(["ca", "rekey", "--force", "--out-cert"]);
    rekey.arg(ca.path("rekeyed.crt")).arg("--out-key");
    rekey.arg(ca.path("rekeyed.key"));
    ca.with_ca(&mut rekey);
    rekey
        .arg(ca.path("issued.crt"))
        .arg(ca.path("enrolled.key"));
    run_refused(&mut rekey);

    assert_eq!(std::fs::read(ca.path("issued.crt")).unwrap(), issued);
    assert!(!ca.path("renewed.crt").exists());
    assert!(!ca.path("rekeyed.crt").exists());
    assert!(!ca.path("rekeyed.key").exists());
}

/// The `grafhome-ca` CLI on a host enrolled with an [`X509Ca`].
struct X509Host<'a> {
    ca: &'a X509Ca,
    config_root: std::path::PathBuf,
    bin: std::path::PathBuf,
    certificate: std::path::PathBuf,
    key: std::path::PathBuf,
}

/// Lay the CA's enrolled material out as `x509 enroll` would, and point the
/// policy's `ca_origin` at the throwaway CA. Everything stays in the CA's temp
/// directory, which is also what lets the non-root CLI run at all.
fn x509_host<'a>(ca: &'a X509Ca, names: &[&str]) -> X509Host<'a> {
    let config_root = prepare_integration_config(ca.temp.path(), &ca.path("password"));
    let port = ca.address.rsplit_once(':').unwrap().1;
    let policy_path = config_root.join("policy/ca.toml");
    let policy = std::fs::read_to_string(&policy_path)
        .unwrap()
        .replacen(
            "dns_name = \"ca-origin.example.test\"",
            "dns_name = \"localhost\"",
            1,
        )
        .replacen("address = \"198.51.100.20\"", "address = \"127.0.0.1\"", 1)
        .replacen("port = 8443", &format!("port = {port}"), 1);
    std::fs::write(policy_path, policy).unwrap();
    let edge_path = config_root.join("policy/hosts/edge-host.toml");
    let edge = std::fs::read_to_string(&edge_path).unwrap().replacen(
        &format!("names = [\"{X509_NAME}\"]"),
        &format!("names = {names:?}"),
        1,
    );
    std::fs::write(edge_path, edge).unwrap();

    let x509_dir = ca.path("x509");
    let deployment_path = config_root.join("config/deployment.env");
    let mut deployment = std::fs::read_to_string(&deployment_path).unwrap();
    deployment.push_str(&format!("GRAFHOME_CA_X509_DIR={}\n", x509_dir.display()));
    std::fs::write(deployment_path, deployment).unwrap();

    let server_step = ca.path("server-step");
    let certificate_dir = x509_dir.join("nfs-client");
    let credential_dir = server_step.join("secrets/hosts/edge-host/x509/nfs-client");
    std::fs::create_dir_all(server_step.join("certs")).unwrap();
    std::fs::create_dir_all(&certificate_dir).unwrap();
    std::fs::create_dir_all(&credential_dir).unwrap();
    std::fs::copy(
        ca.path("step/certs/root_ca.crt"),
        server_step.join("certs/root_ca.crt"),
    )
    .unwrap();
    let key = certificate_dir.join("key.pem");
    for (source, destination) in [
        ("enrolled.key", key.clone()),
        (
            "renewal.pub.json",
            credential_dir.join("provisioner.pub.json"),
        ),
        (
            "renewal.priv.json",
            credential_dir.join("provisioner.priv.json"),
        ),
        ("password", credential_dir.join("renewal-password")),
    ] {
        std::fs::copy(ca.path(source), destination).unwrap();
    }
    X509Host {
        ca,
        bin: ca.path("bin"),
        config_root,
        certificate: certificate_dir.join("cert.pem"),
        key,
    }
}

impl X509Host<'_> {
    fn command(&self, verb: &str, flags: &[&str]) -> Command {
        let path = std::env::var_os("PATH").unwrap();
        let path = std::env::join_paths(
            std::iter::once(self.bin.clone()).chain(std::env::split_paths(&path)),
        )
        .unwrap();
        let mut command = program(env!("CARGO_BIN_EXE_grafhome-ca"));
        command
            .args(["x509", verb, "nfs-client", "--host", "edge-host"])
            .args(flags)
            .arg("--config-root")
            .arg(&self.config_root)
            .env("PATH", path)
            .env("HOME", self.ca.temp.path());
        command
    }

    fn renew(&self) {
        run(&mut self.command("renew", &[]));
    }

    /// The leaf as `step certificate inspect` describes it.
    fn leaf(&self) -> serde_json::Value {
        serde_json::from_str(&stdout(
            program("step")
                .args(["certificate", "inspect", "--format", "json"])
                .arg(&self.certificate),
        ))
        .unwrap()
    }

    /// Replace the live certificate with a real one from the same intermediate,
    /// with the validity given. `step-ca` will not issue one that has expired, and
    /// the renewal is what is under test here, not how this one was made.
    fn seed_certificate(&self, not_before: &str, not_after: &str) {
        run(program("step")
            .args(["certificate", "create", X509_NAME])
            .arg(&self.certificate)
            .args(["--profile", "leaf", "--san", X509_NAME])
            .arg("--key")
            .arg(&self.key)
            .arg("--ca")
            .arg(self.ca.path("step/certs/intermediate_ca.crt"))
            .arg("--ca-key")
            .arg(self.ca.path("step/secrets/intermediate_ca_key"))
            .arg("--ca-password-file")
            .arg(self.ca.path("password"))
            .arg(format!("--not-before={not_before}"))
            .arg(format!("--not-after={not_after}"))
            .args(["--bundle", "--no-password", "--insecure", "--force"]));
    }

    /// Assert the live chain verifies against a truststore holding only the root.
    fn assert_verifies_against_root(&self, name: &str) {
        let root = self.ca.path("step/certs/root_ca.crt");
        assert_eq!(
            std::fs::read_to_string(&root)
                .unwrap()
                .matches("BEGIN CERTIFICATE")
                .count(),
            1,
            "the truststore must hold only the root"
        );
        run(program("step")
            .args(["certificate", "verify"])
            .arg(&self.certificate)
            .arg("--roots")
            .arg(&root)
            .args(["--host", name]));
    }
}

/// Run `command`, expecting it to fail, and return what it printed.
fn failure_output(command: &mut Command) -> (String, String) {
    let output = command.output().unwrap();
    assert!(
        !output.status.success(),
        "command unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn x509_renew_publishes_leaf_plus_intermediate() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    let host = x509_host(&ca, &[X509_NAME]);
    let key = std::fs::read(&host.key).unwrap();

    host.renew();

    let published = std::fs::read_to_string(&host.certificate).unwrap();
    assert_eq!(published.matches("BEGIN CERTIFICATE").count(), 2);
    assert_pinned(&host.leaf(), "client_auth");
    assert_eq!(std::fs::read(&host.key).unwrap(), key);
    host.assert_verifies_against_root(X509_NAME);

    // The intermediate is what makes that work: the leaf alone does not verify.
    let end = "-----END CERTIFICATE-----\n";
    let leaf = &published[..published.find(end).unwrap() + end.len()];
    let leaf_only = ca.path("leaf-only.pem");
    std::fs::write(&leaf_only, leaf).unwrap();
    run_fails(
        program("step")
            .args(["certificate", "verify"])
            .arg(&leaf_only)
            .arg("--roots")
            .arg(ca.path("step/certs/root_ca.crt")),
    );

    // A second run finds nothing to do.
    host.renew();
    assert_eq!(
        std::fs::read_to_string(&host.certificate).unwrap(),
        published
    );
}

#[test]
fn x509_renew_replaces_a_due_certificate_with_the_same_key() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Server) else {
        return;
    };
    let host = x509_host(&ca, &[X509_NAME]);
    let edge_path = host.config_root.join("policy/hosts/edge-host.toml");
    let edge = std::fs::read_to_string(&edge_path).unwrap().replacen(
        "role = \"client\"",
        "role = \"server\"",
        1,
    );
    std::fs::write(edge_path, edge).unwrap();
    let key = std::fs::read(&host.key).unwrap();
    host.seed_certificate("-1h", "4h");
    let due = host.leaf();

    host.renew();

    let renewed = host.leaf();
    assert_ne!(renewed["serial_number"], due["serial_number"]);
    // `step-ca` backdates each certificate slightly, so this is the full lifetime.
    assert!(renewed["validity"]["length"].as_u64().unwrap() >= 24 * 3600);
    assert_pinned(&renewed, "server_auth");
    assert_eq!(
        renewed["subject_key_info"]["fingerprint_sha256"],
        due["subject_key_info"]["fingerprint_sha256"]
    );
    assert_eq!(std::fs::read(&host.key).unwrap(), key);
    host.assert_verifies_against_root(X509_NAME);
}

#[test]
fn x509_renew_recovers_an_expired_certificate() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    let host = x509_host(&ca, &[X509_NAME]);
    host.seed_certificate("-2h", "-1h");
    run_fails(
        program("step")
            .args(["certificate", "verify"])
            .arg(&host.certificate)
            .arg("--roots")
            .arg(ca.path("step/certs/root_ca.crt")),
    );

    host.renew();

    assert_pinned(&host.leaf(), "client_auth");
    host.assert_verifies_against_root(X509_NAME);
}

#[test]
fn x509_status_reports_real_certificates() {
    let Some(ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    let host = x509_host(&ca, &[X509_NAME]);

    let (missing, _) = failure_output(&mut host.command("status", &["--quiet"]));
    assert!(missing.contains("missing"), "{missing}");

    host.seed_certificate("-2h", "-1h");
    let (expired, _) = failure_output(&mut host.command("status", &["--quiet"]));
    assert!(expired.contains("expired"), "{expired}");

    host.seed_certificate("-1h", "7h");
    let (expiring, _) = failure_output(&mut host.command("status", &["--quiet"]));
    assert!(expiring.contains("expires"), "{expiring}");

    host.renew();
    assert_eq!(stdout(&mut host.command("status", &["--quiet"])), "");
    assert!(stdout(&mut host.command("status", &[])).contains("valid until"));

    // A certificate for some other key cannot complete a handshake.
    run(program("step")
        .args(["crypto", "keypair"])
        .arg(ca.path("other.pub"))
        .arg(ca.path("other.key"))
        .args(["--kty", "EC", "--curve", "P-256"])
        .args(["--no-password", "--insecure"]));
    std::fs::copy(ca.path("other.key"), &host.key).unwrap();
    let (mismatched, _) = failure_output(&mut host.command("status", &["--quiet"]));
    assert!(mismatched.contains("does not match"), "{mismatched}");
}

#[test]
fn x509_renew_issues_every_declared_name() {
    const SECOND_NAME: &str = "edge-alias.example.test";
    let names = [X509_NAME, SECOND_NAME];
    let Some(ca) = x509_ca_for(grafhome_ca::policy::X509Role::Client, &names) else {
        return;
    };
    let host = x509_host(&ca, &names);

    host.renew();

    let leaf = host.leaf();
    assert_eq!(
        leaf["subject"]["common_name"],
        serde_json::json!([X509_NAME])
    );
    let mut issued = leaf["extensions"]["subject_alt_name"]["dns_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect::<Vec<_>>();
    issued.sort_unstable();
    assert_eq!(issued, [SECOND_NAME, X509_NAME]);
    host.assert_verifies_against_root(SECOND_NAME);
}

#[test]
fn x509_if_reachable_splits_on_certificate_state_with_the_ca_down() {
    let Some(mut ca) = x509_ca(grafhome_ca::policy::X509Role::Client) else {
        return;
    };
    ca.child.as_mut().kill().unwrap();
    ca.child.as_mut().wait().unwrap();
    let host = x509_host(&ca, &[X509_NAME]);
    let flags = ["--if-enrolled", "--if-reachable", "--quiet"];

    // Missing, then expired: the boot unit must keep looping, and cron stay quiet.
    assert_eq!(
        failure_output(&mut host.command("renew", &flags)),
        (String::new(), String::new())
    );
    host.seed_certificate("-2h", "-1h");
    assert_eq!(
        failure_output(&mut host.command("renew", &flags)),
        (String::new(), String::new())
    );

    // Due but unexpired: a CA outage must not hold up mounts.
    host.seed_certificate("-1h", "4h");
    let seeded = std::fs::read(&host.certificate).unwrap();
    assert_eq!(stdout(&mut host.command("renew", &flags)), "");
    assert_eq!(std::fs::read(&host.certificate).unwrap(), seeded);
}
