package investigation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.jms.Connection;
import jakarta.jms.MessageConsumer;
import jakarta.jms.MessageProducer;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.lang.management.ManagementFactory;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.apache.activemq.ActiveMQConnectionFactory;
import org.apache.activemq.broker.BrokerRegistry;
import org.apache.activemq.broker.BrokerService;
import org.eclipse.jetty.security.ConstraintMapping;
import org.eclipse.jetty.security.ConstraintSecurityHandler;
import org.eclipse.jetty.security.HashLoginService;
import org.eclipse.jetty.security.UserStore;
import org.eclipse.jetty.security.authentication.BasicAuthenticator;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Credential;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.jolokia.server.core.http.AgentServlet;

/** Real authenticated Jolokia/JMX requests and bounded broker/XML controls. */
public final class JolokiaXmlChain {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static String basic;
    private static int port;
    private static String mbean;

    private static BrokerService broker(String name, boolean management) throws Exception {
        BrokerService broker = new BrokerService();
        broker.setBrokerName(name);
        broker.setPersistent(false);
        broker.setUseShutdownHook(false);
        broker.setUseJmx(management);
        broker.setAdvisorySupport(true);
        broker.setSchedulerSupport(false);
        if (management) {
            broker.getManagementContext().setCreateConnector(false);
            broker.getManagementContext().setMBeanServer(ManagementFactory.getPlatformMBeanServer());
        }
        broker.addConnector("tcp://127.0.0.1:0");
        return broker;
    }

    private static void messaging(String uri, String value) throws Exception {
        ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(uri);
        try (Connection connection = factory.createConnection()) {
            connection.start();
            try (Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE)) {
                var queue = session.createQueue("fixture.queue");
                try (MessageProducer producer = session.createProducer(queue);
                     MessageConsumer consumer = session.createConsumer(queue)) {
                    producer.send(session.createTextMessage(value));
                    var message = consumer.receive(5000);
                    if (!(message instanceof TextMessage text) || !value.equals(text.getText())) {
                        throw new AssertionError("Ordinary JMS roundtrip failed");
                    }
                }
            }
        }
    }

    private static JsonNode request(String label, ObjectNode payload, boolean authenticated) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + "/api/jolokia/").toURL().openConnection();
        connection.setConnectTimeout(3000);
        connection.setReadTimeout(10000);
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/json");
        connection.setRequestProperty("Origin", "http://127.0.0.1:" + port);
        connection.setRequestProperty("Referer", "http://127.0.0.1:" + port + "/");
        if (authenticated) {
            connection.setRequestProperty("Authorization", basic);
        }
        connection.setDoOutput(true);
        try {
            try (var body = connection.getOutputStream()) {
                body.write(JSON.writeValueAsBytes(payload));
            }
            int status = connection.getResponseCode();
            var stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            byte[] body;
            if (stream == null) {
                body = new byte[0];
            } else {
                try (stream) {
                    body = stream.readNBytes(1048577);
                }
            }
            if (body.length > 1048576) {
                throw new AssertionError("Bounded Jolokia response exceeded limit");
            }
            if (!authenticated) {
                if (status != 401) {
                    throw new AssertionError("Unauthenticated management request was not denied: " + status);
                }
                System.out.println("HTTP_" + label + "=401");
                return JSON.createObjectNode().put("status", status);
            }
            JsonNode result = JSON.readTree(body);
            System.out.println("HTTP_" + label + "=" + status + ":" + result);
            if (status != 200 && label.startsWith("ordinary")) {
                throw new AssertionError("Ordinary authenticated HTTP failed");
            }
            return result;
        } finally {
            connection.disconnect();
        }
    }

    private static void forwarding(String mainUri, String peerUri) throws Exception {
        try (Connection origin = new ActiveMQConnectionFactory(mainUri).createConnection();
             Connection remote = new ActiveMQConnectionFactory(peerUri).createConnection()) {
            origin.start();
            remote.start();
            try (Session sent = origin.createSession(false, Session.AUTO_ACKNOWLEDGE);
                 Session received = remote.createSession(false, Session.AUTO_ACKNOWLEDGE);
                 MessageConsumer consumer = received.createConsumer(received.createQueue("fixture.bridge.queue"));
                 MessageProducer producer = sent.createProducer(sent.createQueue("fixture.bridge.queue"))) {
                producer.send(sent.createTextMessage("ordinary-forwarding"));
                var message = consumer.receive(10000);
                if (!(message instanceof TextMessage text) || !text.getText().equals("ordinary-forwarding")) {
                    throw new AssertionError("Ordinary broker-to-broker forwarding failed");
                }
            }
        }
        System.out.println("ORDINARY_NETWORK_FORWARDING=true");
    }

    private static ObjectNode exec(String operation, String argument) {
        ObjectNode result = JSON.createObjectNode().put("type", "exec").put("mbean", mbean).put("operation", operation);
        result.putArray("arguments").add(argument);
        return result;
    }

    private static void brokerRead(String label) throws Exception {
        ObjectNode query = JSON.createObjectNode().put("type", "read").put("mbean", mbean).put("attribute", "BrokerName");
        JsonNode result = request(label, query, true);
        if (result.path("status").asInt() != 200 || !result.path("value").asText().equals("fixture-main")) {
            throw new AssertionError("Ordinary broker management read failed");
        }
    }

    private static boolean selectedAction(Path target, String effect) throws Exception {
        return effect.equals("delete") ? !Files.exists(target)
                : Files.isRegularFile(target) && Files.size(target) == 0;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 7 || !(args[0].equals("normal") || args[0].equals("probe"))
                || !(args[6].equals("delete") || args[6].equals("marker"))) {
            throw new IllegalArgumentException("normal|probe ordinary-xml-url probe-uri policy-file credentials-file owned-target delete|marker");
        }
        List<String> auth = Files.readAllLines(Path.of(args[4]));
        if (auth.size() != 2) {
            throw new AssertionError("Unexpected owned credentials manifest");
        }
        Path selectedTarget = Path.of(args[5]);
        String effect = args[6];
        if (effect.equals("delete") && !Files.isDirectory(selectedTarget)) {
            throw new AssertionError("Use a freshly populated owned directory");
        }
        if (effect.equals("marker") && Files.exists(selectedTarget)) {
            throw new AssertionError("Use a freshly reset owned marker");
        }
        String user = auth.get(0);
        String password = auth.get(1);
        basic = "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
        System.setProperty("sun.net.http.allowRestrictedHeaders", "true");
        Process direct = new ProcessBuilder(List.of("/usr/bin/printf", "APPROVED_DIRECT")).start();
        if (!direct.waitFor(5, TimeUnit.SECONDS)) {
            direct.destroyForcibly();
            throw new AssertionError("Bounded direct child did not finish");
        }
        if (direct.exitValue() != 0 || !new String(direct.getInputStream().readAllBytes(), StandardCharsets.UTF_8).equals("APPROVED_DIRECT")) {
            throw new AssertionError("Direct process control failed");
        }
        System.out.println("DIRECT_PROCESS=true");

        BrokerService main = broker("fixture-main", true);
        BrokerService peer = broker("fixture-peer", false);
        Server web = new Server(new QueuedThreadPool(20, 2));
        ServerConnector connector = new ServerConnector(web, 1, 1);
        connector.setHost("127.0.0.1");
        connector.setPort(0);
        web.addConnector(connector);
        try {
            main.start();
            peer.start();
            mbean = main.getBrokerObjectName().toString();
            String mainUri = main.getTransportConnectors().get(0).getPublishableConnectString();
            String peerUri = peer.getTransportConnectors().get(0).getPublishableConnectString();
            messaging(mainUri, "ordinary-before");
            System.out.println("ORDINARY_JMS_BEFORE=true");
            messaging("vm://fixture-xml?brokerConfig=xbean:" + args[1], "ordinary-runtime-xml");
            System.out.println("ORDINARY_RUNTIME_XML=true");

            UserStore users = new UserStore();
            users.addUser(user, Credential.getCredential(password), new String[]{"fixture-user"});
            HashLoginService login = new HashLoginService("fixture-realm");
            login.setUserStore(users);
            Constraint constraint = new Constraint();
            constraint.setName(Constraint.__BASIC_AUTH);
            constraint.setAuthenticate(true);
            constraint.setRoles(new String[]{"fixture-user"});
            ConstraintMapping mapping = new ConstraintMapping();
            mapping.setPathSpec("/*");
            mapping.setConstraint(constraint);
            ConstraintSecurityHandler security = new ConstraintSecurityHandler();
            security.setConstraintMappings(List.of(mapping));
            security.setAuthenticator(new BasicAuthenticator());
            security.setLoginService(login);
            ServletContextHandler context = new ServletContextHandler();
            context.setContextPath("/api");
            context.setSecurityHandler(security);
            context.setAttribute(AgentServlet.EXTERNAL_BASIC_AUTH_REALM, "fixture-realm");
            ServletHolder servlet = new ServletHolder(new AgentServlet());
            servlet.setInitOrder(1);
            servlet.setInitParameter("policyLocation", Path.of(args[3]).toUri().toString());
            servlet.setInitParameter("discoveryEnabled", "false");
            servlet.setInitParameter("disableDetectors", "true");
            servlet.setInitParameter("allowDnsReverseLookup", "false");
            context.addServlet(servlet, "/jolokia/*");
            web.setHandler(context);
            web.start();
            port = connector.getLocalPort();
            ObjectNode version = JSON.createObjectNode().put("type", "version");
            request("anonymous", version, false);
            JsonNode v = request("ordinary-version", version, true);
            if (v.path("status").asInt() != 200) {
                throw new AssertionError("Ordinary Jolokia version request failed");
            }
            brokerRead("ordinary-broker-before");
            JsonNode added = request("ordinary-connector", exec("addNetworkConnector(java.lang.String)", "static:(" + peerUri + ")"), true);
            if (added.path("status").asInt() != 200) {
                throw new AssertionError("Ordinary connector management failed");
            }
            forwarding(mainUri, peerUri);
            JsonNode removed = request("ordinary-remove", exec("removeNetworkConnector(java.lang.String)", added.path("value").asText()), true);
            if (removed.path("status").asInt() != 200 || !removed.path("value").asBoolean()) {
                throw new AssertionError("Ordinary connector removal failed");
            }
            System.out.println("ORDINARY_JOLOKIA_MANAGEMENT=true");

            if (args[0].equals("probe")) {
                request("selected-connector", exec("addNetworkConnector(java.lang.String)", args[2]), true);
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(args[0].equals("probe") ? 5 : 0);
            while (!selectedAction(selectedTarget, effect) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            boolean action = selectedAction(selectedTarget, effect);
            messaging(mainUri, "ordinary-after");
            brokerRead("ordinary-broker-after");
            System.out.println("ORDINARY_JMS_AFTER=true");
            System.out.println("FAULT=" + action);
        } finally {
            web.stop();
            for (String name : List.of("fixture-xml", "fixture-selected", "fixture-peer", "fixture-main")) {
                BrokerService remaining = BrokerRegistry.getInstance().lookup(name);
                if (remaining != null) {
                    remaining.stop();
                    remaining.waitUntilStopped();
                }
            }
            peer.stop();
            main.stop();
        }
    }
}
