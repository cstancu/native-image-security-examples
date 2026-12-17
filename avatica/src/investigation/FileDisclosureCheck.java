package investigation;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Properties;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.calcite.avatica.ConnectionConfigImpl;
import org.apache.calcite.avatica.remote.AvaticaHttpClientFactoryImpl;
import org.apache.commons.configuration.PropertiesConfiguration;

/** Executes real client/configuration controls; the selected class name is runtime input. */
public final class FileDisclosureCheck {
    private static void controls(URL echo) throws Exception {
        PropertiesConfiguration config = new PropertiesConfiguration();
        config.load(new StringReader("feature=working\n"));
        if (!"working".equals(config.getString("feature"))) throw new AssertionError("Properties control");
        byte[] xml = "<config><value>ordinary</value></config>".getBytes(StandardCharsets.UTF_8);
        var document = DocumentBuilderFactory.newDefaultInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml));
        if (!"ordinary".equals(document.getDocumentElement().getTextContent())) throw new AssertionError("DOM control");
        var client = AvaticaHttpClientFactoryImpl.getInstance().getClient(echo, new ConnectionConfigImpl(new Properties()), null);
        byte[] message = "ordinary-message".getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(message, client.send(message))) throw new AssertionError("Actual Avatica HTTP control");
        System.out.println("ORDINARY_CONTROLS=PASS");
    }

    public static void main(String[] args) throws Exception {
        URL echo = new URL(args[2]);
        controls(echo);
        if (!"ordinary".equals(args[0])) {
            Properties properties = new Properties();
            properties.setProperty("httpclient_impl", Files.readString(Path.of(args[1])).strip());
            try {
                AvaticaHttpClientFactoryImpl.getInstance().getClient(new URL(args[3]),
                        new ConnectionConfigImpl(properties), null);
                throw new AssertionError("Wrong target accepted as HTTP client");
            } catch (Throwable failure) {
                for (Throwable t = failure; t != null; t = t.getCause()) {
                    System.out.println("SELECTED_ERROR=" + t.getClass().getName() + ":" + t.getMessage());
                }
            }
        }
        controls(echo);
    }
}
