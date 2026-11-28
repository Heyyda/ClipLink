using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using ClipLink;

static class ChannelChecks
{
    public static async Task Run(string address)
    {
        using var api = new HttpClient { BaseAddress = new(address) };
        var sessions = new List<Session>();
        var rooms = new List<ChannelIdentity>();
        var invite = ChannelIdentity.Invite("Office");
        try
        {
            for(int i=0;i<3;i++)
            {
                using var key = Crypto.NewKey();
                using var login = await api.PostAsJsonAsync("register",new Credentials("room-"+Guid.NewGuid().ToString("N"),
                    Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), "test",Crypto.PublicKey(key)));
                login.EnsureSuccessStatusCode();
                var s = (await login.Content.ReadFromJsonAsync<Session>())!;
                sessions.Add(s);
                var room = new ChannelIdentity(i==2 ? ChannelIdentity.Invite("Other") : invite,s.Device,"Test "+i);
                rooms.Add(room);
                await Post(i,"join",room.Join);
            }
            var a = rooms[0]; var b = rooms[1];
            var state = await Poll(0);
            if(state.Members.Length!=2 || !state.Members.All(a.Valid)) throw new Exception("Roster");
            if(a.Valid(b.Join.Member with { Name="Changed" })) throw new Exception("Identity proof");
            byte[][] contents = [[1,.. "Office"u8], [2,..Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jzXkAAAAASUVORK5CYII=")]];
            foreach(var data in contents) await Post(0,"send",a.Seal(b.Join.Member,data));
            foreach(var data in contents)
            {
                var msg = (await Poll(1)).Incoming ?? throw new Exception("Missing item");
                if(!b.Open(msg).SequenceEqual(data)) throw new Exception("Payload");
                var next = await Poll(1,msg.Item.Id);
                if(next.Incoming?.Item.Id == msg.Item.Id) throw new Exception("Ack");
            }
            if((await Poll(0)).Incoming!=null || (await Poll(2)).Incoming!=null) throw new Exception("Inbox isolation");
            api.DefaultRequestHeaders.Authorization = new("Bearer",sessions[1].Token);
            using var latest = await api.GetAsync("latest");
            if(latest.StatusCode!=HttpStatusCode.NoContent) throw new Exception("Personal clipboard changed");
            await Post(1,"leave",Query(1));
            if((await Poll(0)).Members.Length!=1) throw new Exception("Presence after leaving");
            using var offline = await Request(0,"send",a.Seal(b.Join.Member,contents[0]));
            if(offline.StatusCode!=HttpStatusCode.NotFound) throw new Exception("Offline recipient");
            Console.WriteLine("PASS private cross-account text and PNG, membership proofs, FIFO and ack, separate rooms and personal clipboard, leave");
        }
        finally
        {
            for(int i=0;i<sessions.Count;i++)
            {
                api.DefaultRequestHeaders.Authorization = new("Bearer",sessions[i].Token);
                using var removed = await api.DeleteAsync("devices/"+sessions[i].Device);
            }
            foreach(var room in rooms)room.Dispose();
        }
        ChannelPoll Query(int i,Guid? ack=null) => new(rooms[i].Join.Room,rooms[i].Join.Member.PublicKey,ack);
        Task<HttpResponseMessage> Request<T>(int i,string action,T value)
        {
            api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",sessions[i].Token);
            return api.PostAsJsonAsync("channel/"+action,value);
        }
        async Task Post<T>(int i,string action,T value)
        {
            using var response = await Request(i,action,value);
            response.EnsureSuccessStatusCode();
        }
        async Task<ChannelSnapshot> Poll(int i,Guid? ack=null)
        {
            using var response = await Request(i,"poll",Query(i,ack));
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<ChannelSnapshot>())!;
        }
    }
}
