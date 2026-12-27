public class Vault {
    public int caps = 226;
    public readonly int locked = 42;
    public static int shared = 100;
    public float Award() { return 225.5f; }
    public int Cost() { return 10; }
    public void UseBox() { if (caps > 0) { caps--; Notify(); } }
    public void Notify() { shared++; }
    public void Protected() { try { UseBox(); } finally { Notify(); } }
    public void Output(out int value) { value = 7; }
    public int Small() { return 2; }
}
