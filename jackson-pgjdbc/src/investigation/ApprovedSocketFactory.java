package investigation;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import javax.net.SocketFactory;

public final class ApprovedSocketFactory extends SocketFactory {
	public ApprovedSocketFactory() {
		System.setProperty("investigation.approved", "true");
	}
	@Override
	public Socket createSocket() throws IOException {
		throw new IOException("No network operation in this factory control");
	}
	@Override
	public Socket createSocket(String host, int port) throws IOException {
		throw new IOException("No network operation in this factory control");
	}
	@Override
	public Socket createSocket(InetAddress host, int port) throws IOException {
		throw new IOException("No network operation in this factory control");
	}
	@Override
	public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
		throw new IOException("No network operation in this factory control");
	}
	@Override
	public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
		throw new IOException("No network operation in this factory control");
	}
}
