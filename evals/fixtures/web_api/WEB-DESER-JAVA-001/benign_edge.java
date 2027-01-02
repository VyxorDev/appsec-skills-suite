import com.fasterxml.jackson.databind.ObjectMapper;

public class SafeDeser {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public <T> T read(String json, Class<T> type) throws Exception {
        return MAPPER.readValue(json, type);
    }
}
