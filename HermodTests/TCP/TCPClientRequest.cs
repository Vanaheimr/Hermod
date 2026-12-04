/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System;
using System.Threading;
using System.Net.Sockets;
using System.Collections.Generic;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod;

using System.IO;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// Initiate a TCP client request.
    /// </summary>
    public class TCPClientRequest
    {

        #region Data

        private readonly TcpClient      TCPClient;
        private readonly NetworkStream  TCPStream;

        #endregion

        public TCPClientRequest(String Hostname, IPPort Port)
        {
            TCPClient = new TcpClient(Hostname, Port.ToInt32());
            TCPStream = TCPClient.GetStream();
        }

        #region Send(Data)

        public TCPClientRequest Send(String Data)
        {
            var data = Data.ToUTF8Bytes();
            TCPStream.Write(data, 0, data.Length);
            return this;
        }

        #endregion

        #region Wait(Milliseconds)

        public TCPClientRequest Wait(UInt32 Milliseconds)
        {
            Thread.Sleep((Int32) Milliseconds);
            return this;
        }

        #endregion

        public TCPClientRequest FinishCurrentRequest()
        {
            // HTTP line endings are CRLF by protocol definition — Environment.NewLine
            // is "\n" on Linux, which the HTTP header parser rightly never accepts
            // as the end of the header block.
            Send("\r\n\r\n");
            return this;
        }

        public String Response
        {
            get
            {

                var memoryStream  = new MemoryStream();
                var buffer        = new Byte[65335];

                if (!TCPStream.DataAvailable)
                    TCPClient.Client.Poll(2_000_000, SelectMode.SelectRead);

                while (TCPStream.DataAvailable)
                {
                    var read = TCPStream.Read(buffer, 0, buffer.Length);
                    if (read <= 0)
                        break;
                    memoryStream.Write(buffer, 0, read);
                    if (!TCPStream.DataAvailable)
                        TCPClient.Client.Poll(10_000, SelectMode.SelectRead);
                }

                TCPClient.Close();

                return memoryStream.ToArray().ToUTF8String();

            }
        }

        public void Close()
        {
            Send("\r\n\r\n");
            TCPClient.Close();
        }

    }

}
