import java.io.*;

public class Loader {
    Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(info -> ObjectInputFilter.Status.REJECTED);
        return ois.readObject();
    }
}
