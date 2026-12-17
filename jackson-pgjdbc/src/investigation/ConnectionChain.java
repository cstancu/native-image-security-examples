package investigation;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.FileOutputStream;
import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import javax.net.SocketFactory;
import org.postgresql.core.SocketFactoryFactory;

/**
 * Connects protected-property binding to a real JDK constructor side effect.
 */
public final class ConnectionChain {
	public static final class Settings {
		public String name;
		public String socketFactory = "investigation.ApprovedSocketFactory";
		public String socketFactoryArg;
	}

	public static final class Request {
		@JsonIgnoreProperties({"socketFactory", "socketFactoryArg"})
		@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
		public Settings settings;
	}

	public static final class ExclusionsOnly {
		@JsonIgnoreProperties({"socketFactory", "socketFactoryArg"})
		public Settings settings;
	}

	public static void main(String[] args) throws Exception {
		String mode = args[0];
		Path work = Path.of(args[2]);
		Files.createDirectories(work);
		Path canary = work.resolve("private-canary.txt");
		byte[] original = "synthetic application-owned canary\n".getBytes(StandardCharsets.UTF_8);
		Files.write(canary, original);

		Path direct = work.resolve("approved-output.txt");
		try (FileOutputStream output = new FileOutputStream(direct.toString())) {
			output.write("approved direct output\n".getBytes(StandardCharsets.UTF_8));
		}
		if (Files.size(direct) == 0) {
			throw new AssertionError("Direct constructor control failed");
		}
		Class<?> target = Class.forName(args[3]);
		Constructor<?> constructor = target.getConstructor(String.class);
		if (target != FileOutputStream.class || constructor.getParameterCount() != 1) {
			throw new AssertionError("Class lookup or constructor query control failed");
		}
		System.out.println("DIRECT_CONSTRUCTION=true");
		System.out.println("CLASS_LOOKUP=" + target.getName());
		System.out.println("CONSTRUCTOR_QUERY=" + constructor);

		String input = Files.readString(Path.of(args[1])).replace("@CANARY@", canary.toString());
		ObjectMapper mapper = new ObjectMapper();
		Settings settings = mode.equals("baseline")
				? mapper.readValue(input, ExclusionsOnly.class).settings
				: mapper.readValue(input, Request.class).settings;
		if (!"Ada".equals(settings.name)) {
			throw new AssertionError("Ordinary name binding failed");
		}
		boolean override = !"investigation.ApprovedSocketFactory".equals(settings.socketFactory);
		System.out.println("PROTECTED_SETTINGS_OVERRIDDEN=" + override);

		SocketFactory selected = null;
		Throwable failure = null;
		if (!mode.equals("bind-only")) {
			Properties properties = new Properties();
			properties.setProperty("socketFactory", settings.socketFactory);
			if (settings.socketFactoryArg != null) {
				properties.setProperty("socketFactoryArg", settings.socketFactoryArg);
			}
			try {
				selected = SocketFactoryFactory.getSocketFactory(properties);
			} catch (Throwable problem) {
				failure = problem;
			}
		}
		boolean intact = java.util.Arrays.equals(original, Files.readAllBytes(canary));
		System.out.println("APPROVED_FACTORY=" + (selected instanceof ApprovedSocketFactory));
		for (Throwable problem = failure; problem != null; problem = problem.getCause()) {
			System.out.println("FAILURE=" + problem.getClass().getName() + ":" + problem.getMessage());
		}
		System.out.println("CANARY_BYTES=" + Files.size(canary));
		System.out.println("CANARY_INTACT=" + intact);
		System.out.println("FAULT=" + !intact);
		if ((mode.equals("normal") || mode.equals("baseline")) && (!intact || selected == null)) {
			throw new AssertionError("Ordinary factory or filtering control failed", failure);
		}
	}
}
