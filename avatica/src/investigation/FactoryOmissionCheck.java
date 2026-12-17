package investigation;

import java.io.StringReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Properties;
import org.apache.calcite.avatica.remote.AvaticaCommonsHttpClientImpl;
import org.apache.commons.configuration.PropertiesConfiguration;
import org.apache.commons.configuration.XMLConfiguration;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;

/** A fixed HTTP client and trusted XML configuration do not need the dynamic client factory. */
public final class FactoryOmissionCheck {
    private static void controls(URL echo) throws Exception {
        PropertiesConfiguration properties = new PropertiesConfiguration();
        properties.load(new StringReader("feature=working\n"));
        if (!"working".equals(properties.getString("feature"))) throw new AssertionError("Properties control");
        XMLConfiguration xml = new XMLConfiguration(new URL(echo, "/ordinary.xml"));
        if (!"ordinary".equals(xml.getString("value"))) throw new AssertionError("Actual XMLConfiguration control");
        var client = new AvaticaCommonsHttpClientImpl(echo);
        var pool = new PoolingHttpClientConnectionManager();
        try {
            client.setHttpClientPool(pool);
            byte[] message = "ordinary-message".getBytes(StandardCharsets.UTF_8);
            if (!Arrays.equals(message, client.send(message))) throw new AssertionError("Actual HTTP client control");
        } finally {
            pool.close();
        }
        System.out.println("ORDINARY_CONTROLS=PASS");
    }

    public static void main(String[] args) throws Exception {
        URL echo = new URL(args[2]);
        controls(echo);
        if (!"ordinary".equals(args[0])) {
            Properties input = new Properties();
            try (var reader = Files.newBufferedReader(Path.of(args[1]))) { input.load(reader); }
            Properties clientProperties = new Properties();
            clientProperties.setProperty("httpclient_impl", input.getProperty("selected_class"));
            try {
                Class<?> factoryClass = Class.forName(input.getProperty("factory_class"));
                Class<?> configClass = Class.forName(input.getProperty("config_class"));
                Object config = configClass.getConstructor(Properties.class).newInstance(clientProperties);
                Object factory = factoryClass.getMethod("getInstance").invoke(null);
                factoryClass.getMethod("getClient", URL.class,
                        Class.forName(input.getProperty("config_interface")),
                        Class.forName(input.getProperty("kerberos_class")))
                        .invoke(factory, new URL(args[3]), config, null);
                throw new AssertionError("Wrong client target accepted");
            } catch (Throwable failure) {
                for (Throwable t = failure; t != null; t = t.getCause()) {
                    System.out.println("SELECTED_ERROR=" + t.getClass().getName() + ":" + t.getMessage());
                }
            }
        }
        controls(echo);
    }
}
