using System;
using MaloryUnity;
class Harness {
    static void Main(string[] args) {
        Vault v = new Vault();
        Bridge b = new Bridge();
        string cmd;
        while((cmd=Console.ReadLine())!=null) {
            if(cmd=="use") v.UseBox();
            if(cmd=="change") v.caps++;
            if(cmd=="poll") b.Poll(args[0], ()=>new object[]{v}, o=>true);
            Console.WriteLine(v.caps+" "+v.Cost());
        }
    }
}
