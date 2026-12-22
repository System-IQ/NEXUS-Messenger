use iroh::endpoint::presets;
use iroh::Endpoint;
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Duration};

const ALPN: &[u8] = b"nexus/1";
const MESSAGE: &[u8] = b"NEXUS_REAL_QUIC_TEST";

#[tokio::test]
async fn two_endpoints_exchange_real_message() {
    let endpoint_a = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .expect("endpoint A bind failed");

    let endpoint_b = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .expect("endpoint B bind failed");

    let address_b = endpoint_b.addr();

    let receiver = tokio::spawn(async move {
        let incoming = endpoint_b
            .accept()
            .await
            .expect("accept failed");

        let connection = incoming
            .await
            .expect("incoming connection failed");

        let (_send, mut receive) = connection
            .accept_bi()
            .await
            .expect("accept stream failed");

        receive
            .read_to_end(1024)
            .await
            .expect("receive failed")
    });

    let connection = timeout(
        Duration::from_secs(30),
        endpoint_a.connect(address_b, ALPN),
    )
    .await
    .expect("connection timeout")
    .expect("connection failed");

    let (mut send, _receive) = connection
        .open_bi()
        .await
        .expect("open stream failed");

    send.write_all(MESSAGE)
        .await
        .expect("send failed");

    send.finish()
        .expect("finish failed");

    let received = timeout(Duration::from_secs(30), receiver)
        .await
        .expect("receive timeout")
        .expect("receiver task failed");

    assert_eq!(received.as_slice(), MESSAGE);

    endpoint_a.close().await;

    println!("SUCCESS: Real QUIC message delivered and verified.");
}
